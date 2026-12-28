#include <stdio.h>
#include <string.h>
#include "md5.h"

static void hex(const unsigned char *d, char *out) {
    static const char *h = "0123456789abcdef";
    int i;
    for (i = 0; i < 16; i++) { out[i * 2] = h[d[i] >> 4]; out[i * 2 + 1] = h[d[i] & 15]; }
    out[32] = 0;
}

static int check(const char *msg, size_t n, const char *expect) {
    md5_ctx c;
    unsigned char d[16];
    char s[33];
    md5_init(&c);
    md5_update(&c, msg, n);
    md5_final(&c, d);
    hex(d, s);
    printf("  %-22s %s  %s\n", msg && *msg ? msg : "(empty)", s, strcmp(s, expect) ? "FAIL" : "OK");
    return strcmp(s, expect) == 0;
}

int main(void) {
    int ok = 1;
    printf("MD5 test vectors:\n");
    ok &= check("", 0, "d41d8cd98f00b204e9800998ecf8427e");
    ok &= check("a", 1, "0cc175b9c0f1b6a831c399e269772661");
    ok &= check("abc", 3, "900150983cd24fb0d6963f7d28e17f72");
    ok &= check("message digest", 14, "f96b697d7cb7938d525a2f31aaf161d0");
    ok &= check("abcdefghijklmnopqrstuvwxyz", 26, "c3fcd3d76192e4007dfb496cca67e13b");
    ok &= check("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 62,
                "d174ab98d277d9f5a5611c2c9f419d9f");
    ok &= check("12345678901234567890123456789012345678901234567890123456789012345678901234567890", 80,
                "57edf4a22be3c955ac49da2e2107b67a");
    /* 56 字节 / 64 字节边界 */
    ok &= check("0123456789012345678901234567890123456789012345678901234567890123456789", 70,
                "109eb12c10c45d94ddac8eca7b818bed");
    printf("%s\n", ok ? "ALL PASS" : "SOME FAILED");
    return ok ? 0 : 1;
}
