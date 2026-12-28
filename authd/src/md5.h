/* md5.h - 精简 MD5（RFC 1321） */
#ifndef MD5_H
#define MD5_H
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t a, b, c, d;
    uint64_t len;
    unsigned char buf[64];
} md5_ctx;

void md5_init(md5_ctx *c);
void md5_update(md5_ctx *c, const void *data, size_t n);
void md5_final(md5_ctx *c, unsigned char out[16]);
#endif
