/* md5.c - 精简 MD5 实现 */
#include <string.h>
#include "md5.h"

/* ======================= MD5 ======================= */

static const uint32_t K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};

static const int S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                          5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                          4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                          6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};

static void md5_block(md5_ctx *c, const unsigned char *p) {
    uint32_t m[16], A = c->a, B = c->b, C = c->c, D = c->d, f, g, t;
    int i;
    for (i = 0; i < 16; i++)
        m[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
               ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);
    for (i = 0; i < 64; i++) {
        if (i < 16) { f = (B & C) | (~B & D); g = i; }
        else if (i < 32) { f = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = B ^ C ^ D; g = (3 * i + 5) & 15; }
        else { f = C ^ (B | ~D); g = (7 * i) & 15; }
        t = D; D = C; C = B;
        uint32_t tmp = A + f + K[i] + m[g];
        B = B + ((tmp << S[i]) | (tmp >> (32 - S[i])));
        A = t;
    }
    c->a += A; c->b += B; c->c += C; c->d += D;
}

void md5_init(md5_ctx *c) {
    c->a = 0x67452301; c->b = 0xefcdab89; c->c = 0x98badcfe; c->d = 0x10325476; c->len = 0;
}
void md5_update(md5_ctx *c, const void *data, size_t n) {
    const unsigned char *p = (const unsigned char *)data;
    size_t idx = c->len & 63;
    c->len += n;
    if (idx) {
        size_t need = 64 - idx;
        if (n < need) { memcpy(c->buf + idx, p, n); return; }
        memcpy(c->buf + idx, p, need); md5_block(c, c->buf); p += need; n -= need;
    }
    while (n >= 64) { md5_block(c, p); p += 64; n -= 64; }
    if (n) memcpy(c->buf, p, n);
}
void md5_final(md5_ctx *c, unsigned char out[16]) {
    uint64_t bits = c->len * 8;
    unsigned char pad[72];
    size_t idx = c->len & 63;
    size_t padlen = (idx < 56) ? (56 - idx) : (120 - idx);
    unsigned char lenb[8];
    int i;
    memset(pad, 0, padlen);
    pad[0] = 0x80;
    md5_update(c, pad, padlen);
    for (i = 0; i < 8; i++) lenb[i] = (unsigned char)((bits >> (8 * i)) & 0xff);
    md5_update(c, lenb, 8);
    for (i = 0; i < 4; i++) {
        out[i] = (unsigned char)(c->a >> (8 * i));
        out[4 + i] = (unsigned char)(c->b >> (8 * i));
        out[8 + i] = (unsigned char)(c->c >> (8 * i));
        out[12 + i] = (unsigned char)(c->d >> (8 * i));
    }
}

