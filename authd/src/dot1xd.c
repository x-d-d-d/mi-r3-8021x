/* dot1xd.c - 802.1X / EAP-MD5 有线认证客户端
 * 针对"服务器在 MD5 Response 后再次发送 EAP-Request/MD5"的私有流程：
 * 每一次 Request/MD5 都回复，且 Response 携带 identity。
 * 零依赖，musl 静态编译。
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>

#include "md5.h"

/* ======================= 802.1X ======================= */
static const unsigned char PAE_GROUP[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x03};
static int g_fd = -1, g_ifindex = 0;
static unsigned char g_mac[6];

static const char *g_user, *g_pass, *g_state = "/var/run/dot1x.state";
static int g_quiet;

static void logmsg(const char *fmt, ...) {
    va_list ap;
    if (g_quiet) return;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
}

static void set_state(const char *s) {
    FILE *f;
    if (!g_state) return;
    f = fopen(g_state, "w");
    if (f) { fprintf(f, "%s\n", s); fclose(f); }
}

static int send_eapol(const unsigned char *dst, unsigned char type,
                      const unsigned char *payload, int plen) {
    unsigned char frame[700];
    int n = 0;
    struct sockaddr_ll sa;
    memcpy(frame + n, dst, 6); n += 6;
    memcpy(frame + n, g_mac, 6); n += 6;
    frame[n++] = 0x88; frame[n++] = 0x8e;
    frame[n++] = 1;    /* EAPOL version 1 */
    frame[n++] = type;
    frame[n++] = (unsigned char)((plen >> 8) & 0xff);
    frame[n++] = (unsigned char)(plen & 0xff);
    if (plen > 0) { memcpy(frame + n, payload, plen); n += plen; }
    if (n < 60) { memset(frame + n, 0, 60 - n); n = 60; }
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_PAE);
    sa.sll_ifindex = g_ifindex;
    sa.sll_halen = 6;
    memcpy(sa.sll_addr, dst, 6);
    return (int)sendto(g_fd, frame, n, 0, (struct sockaddr *)&sa, sizeof(sa));
}

static int build_eap(unsigned char *out, int code, int id, int type,
                     const unsigned char *data, int dlen) {
    int len = 4 + 1 + dlen;
    out[0] = (unsigned char)code;
    out[1] = (unsigned char)id;
    out[2] = (unsigned char)((len >> 8) & 0xff);
    out[3] = (unsigned char)(len & 0xff);
    out[4] = (unsigned char)type;
    if (dlen > 0) memcpy(out + 5, data, dlen);
    return len;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* 读 /sys/class/net/<if>/carrier 判断物理链路是否就绪 */
static int carrier_up(const char *ifn) {
    char path[128], b[8];
    int fdn, n;
    snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", ifn);
    fdn = open(path, O_RDONLY);
    if (fdn < 0) return 1; /* 读不到就不阻塞 */
    n = (int)read(fdn, b, sizeof(b) - 1);
    close(fdn);
    if (n <= 0) return 0;
    b[n] = 0;
    return b[0] == '1';
}

int main(int argc, char **argv) {
    const char *ifname = "eth0.2";
    int c, id_rounds = 0, md5_rounds = 0, authed = 0;
    long last_activity;
    unsigned char buf[2048];
    struct sockaddr_ll sa;
    struct ifreq ifr;
    struct timeval tv;
    int s;

    while ((c = getopt(argc, argv, "i:u:p:s:q")) != -1) {
        switch (c) {
        case 'i': ifname = optarg; break;
        case 'u': g_user = optarg; break;
        case 'p': g_pass = optarg; break;
        case 's': g_state = optarg; break;
        case 'q': g_quiet = 1; break;
        default:
            fprintf(stderr, "usage: %s -i eth0.2 -u NETID -p PASSWORD\n", argv[0]);
            return 2;
        }
    }
    if (!g_user) { fprintf(stderr, "need -u\n"); return 2; }
    if (!g_pass) g_pass = getenv("DOT1X_PASSWORD");
    if (!g_pass) g_pass = "";

    g_ifindex = (int)if_nametoindex(ifname);
    if (!g_ifindex) {
        /* 开机瞬间 VLAN 子接口可能还没建好，等待而非退出 */
        int w;
        for (w = 0; w < 120 && !g_ifindex; w++) {
            sleep(1);
            g_ifindex = (int)if_nametoindex(ifname);
        }
        if (!g_ifindex) { fprintf(stderr, "if_nametoindex(%s) failed\n", ifname); return 1; }
    }

    s = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(s, SIOCGIFHWADDR, &ifr) < 0) { perror("SIOCGIFHWADDR"); return 1; }
    close(s);
    memcpy(g_mac, ifr.ifr_hwaddr.sa_data, 6);

    logmsg("iface=%s mac=%02x:%02x:%02x:%02x:%02x:%02x identity=%s",
           ifname, g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5], g_user);

    /* 开机时接口可能尚未就绪，等物理链路起来再认证（最多 120s） */
    if (!carrier_up(ifname)) {
        int w;
        logmsg("waiting for link on %s ...", ifname);
        for (w = 0; w < 240 && !carrier_up(ifname); w++) usleep(500000);
        logmsg("link %s", carrier_up(ifname) ? "ready" : "still down");
    }

    g_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_PAE));
    if (g_fd < 0) { perror("socket(AF_PACKET)"); return 1; }
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_PAE);
    sa.sll_ifindex = g_ifindex;
    if (bind(g_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { perror("bind"); return 1; }

    tv.tv_sec = 2; tv.tv_usec = 0;
    setsockopt(g_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    set_state("starting");
    send_eapol(PAE_GROUP, 1, NULL, 0); /* EAPOL-Start */
    logmsg("-> EAPOL-Start");
    last_activity = now_ms();

    for (;;) {
        int n, code, id, etype, elen;
        const unsigned char *eap;

        /* 已认证后放宽重试窗口，避免打断已建立的会话 */
        if (now_ms() - last_activity > (authed ? 150000 : 45000)) {
            logmsg("no response for 45s, restart");
            id_rounds = md5_rounds = 0;
            authed = 0;
            set_state("restart");
            send_eapol(PAE_GROUP, 1, NULL, 0);
            logmsg("-> EAPOL-Start");
            last_activity = now_ms();
        }

        n = (int)recv(g_fd, buf, sizeof(buf), 0);
        if (n < 22) continue;
        if (buf[12] != 0x88 || buf[13] != 0x8e) continue;
        if (memcmp(buf + 6, g_mac, 6) == 0) continue;   /* 自己发的 */
        if (buf[15] != 0) continue;                      /* 只处理 EAP packet */

        eap = buf + 18;
        code = eap[0];
        id = eap[1];
        elen = (eap[2] << 8) | eap[3];
        if (elen < 4) continue;
        if (code == 2) continue; /* 别人的 Response（共享广播域），忽略 */
        etype = (elen > 4) ? eap[4] : 0;
        last_activity = now_ms();

        if (code == 1 && etype == 1) {             /* Request/Identity */
            unsigned char body[300];
            int bl = build_eap(body, 2, id, 1, (const unsigned char *)g_user, (int)strlen(g_user));
            send_eapol(PAE_GROUP, 0, body, bl);
            id_rounds++;
            logmsg("<- Request/Identity id=%d -> Response/Identity \"%s\"", id, g_user);
        } else if (code == 1 && etype == 4) {      /* Request/MD5-Challenge */
            unsigned char body[400], digest[16];
            unsigned char data[300];
            md5_ctx ctx;
            int size, dlen = 0, bl;
            if (elen < 6) continue;
            size = eap[5];
            if (elen < 6 + size || size <= 0 || size > 64) continue;
            md5_init(&ctx);
            md5_update(&ctx, &id, 1);
            md5_update(&ctx, g_pass, strlen(g_pass));
            md5_update(&ctx, eap + 6, (size_t)size);
            md5_final(&ctx, digest);
            data[dlen++] = (unsigned char)sizeof(digest);
            memcpy(data + dlen, digest, sizeof(digest));
            dlen += sizeof(digest);
            memcpy(data + dlen, g_user, strlen(g_user));   /* 关键：带 identity */
            dlen += (int)strlen(g_user);
            bl = build_eap(body, 2, id, 4, data, dlen);
            send_eapol(PAE_GROUP, 0, body, bl);
            md5_rounds++;
            logmsg("<- Request/MD5 id=%d vsa=%dB -> Response/MD5 (round %d)",
                   id, elen - 6 - size, md5_rounds);
        } else if (code == 3) {                    /* Success */
            logmsg("[SUCCESS] authenticated (id=%d)", id);
            if (!authed) { authed = 1; set_state("authenticated"); }
        } else if (code == 4) {                    /* Failure */
            logmsg("[FAILURE] rejected (id=%d)", id);
            set_state("failed");
            id_rounds = md5_rounds = 0;
            authed = 0;
            sleep(5);
            send_eapol(PAE_GROUP, 1, NULL, 0);
            logmsg("-> EAPOL-Start (retry)");
            last_activity = now_ms();
        } else {
            logmsg("< unknown EAP code=%d id=%d type=%d elen=%d", code, id, etype, elen);
        }
    }
    return 0;
}
