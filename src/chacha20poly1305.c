// ChaCha20-Poly1305 AEAD (RFC 8439). The authenticator itself lives in
// poly1305.c, because NaCl's secretbox needs the same primitive without this
// construction's padding and length framing.
#include <string.h>
#include "tscrypto.h"
#include "poly1305.h"

// ---------------- ChaCha20 ----------------

static uint32_t rotl32(uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }

static uint32_t ld32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void st32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

// Whole words at once where the machine is little-endian and both buffers
// are aligned: one load instead of four. Not through memcpy: GCC for the
// ESP32-S3 calls the function for these four bytes, and that is slower than
// loading them one at a time.
#if defined(__GNUC__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define WORD_XOR 1
typedef uint32_t __attribute__((may_alias)) word_alias;
static uint32_t ld32a(const uint8_t *p) { return *(const word_alias *)(const void *)p; }
static void st32a(uint8_t *p, uint32_t v) { *(word_alias *)(void *)p = v; }
#endif

static void chacha20_setup(uint32_t s[16], const uint8_t key[32],
                           uint32_t counter, const uint8_t nonce[12]) {
    int i;
    s[0] = 0x61707865; s[1] = 0x3320646e;      // "expand 32-byte k"
    s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (i = 0; i < 8; i++) s[4 + i] = ld32le(key + i * 4);
    s[12] = counter;
    for (i = 0; i < 3; i++) s[13 + i] = ld32le(nonce + i * 4);
}

// One block of keystream, as words.
static void chacha20_words(uint32_t x[16], const uint32_t s[16]) {
    uint32_t x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3];
    uint32_t x4 = s[4], x5 = s[5], x6 = s[6], x7 = s[7];
    uint32_t x8 = s[8], x9 = s[9], x10 = s[10], x11 = s[11];
    uint32_t x12 = s[12], x13 = s[13], x14 = s[14], x15 = s[15];
    int i;

#define QR(a, b, c, d)                          \
    do {                                        \
        a += b; d = rotl32(d ^ a, 16);          \
        c += d; b = rotl32(b ^ c, 12);          \
        a += b; d = rotl32(d ^ a, 8);           \
        c += d; b = rotl32(b ^ c, 7);           \
    } while (0)

    for (i = 0; i < 10; i++) {
        QR(x0, x4,  x8, x12); QR(x1, x5,  x9, x13);
        QR(x2, x6, x10, x14); QR(x3, x7, x11, x15);
        QR(x0, x5, x10, x15); QR(x1, x6, x11, x12);
        QR(x2, x7,  x8, x13); QR(x3, x4,  x9, x14);
    }
#undef QR

    x[0] = x0 + s[0];    x[1] = x1 + s[1];    x[2] = x2 + s[2];    x[3] = x3 + s[3];
    x[4] = x4 + s[4];    x[5] = x5 + s[5];    x[6] = x6 + s[6];    x[7] = x7 + s[7];
    x[8] = x8 + s[8];    x[9] = x9 + s[9];    x[10] = x10 + s[10]; x[11] = x11 + s[11];
    x[12] = x12 + s[12]; x[13] = x13 + s[13]; x[14] = x14 + s[14]; x[15] = x15 + s[15];
}

static void chacha20_block(uint8_t out[64], const uint8_t key[32],
                           uint32_t counter, const uint8_t nonce[12]) {
    uint32_t s[16], x[16];
    int i;
    chacha20_setup(s, key, counter, nonce);
    chacha20_words(x, s);
    for (i = 0; i < 16; i++) st32le(out + i * 4, x[i]);
}

static void chacha20_xor(uint8_t *out, const uint8_t *in, size_t len,
                         const uint8_t key[32], uint32_t counter,
                         const uint8_t nonce[12]) {
    uint32_t s[16], x[16];
    uint8_t block[64];
    size_t j;
    int i;

    chacha20_setup(s, key, counter, nonce);
    while (len) {
        size_t n = len < 64 ? len : 64;
        chacha20_words(x, s);
        s[12]++;
#ifdef WORD_XOR
        if (n == 64 && (((uintptr_t)out | (uintptr_t)in) & 3) == 0) {
            for (i = 0; i < 16; i++) st32a(out + i * 4, ld32a(in + i * 4) ^ x[i]);
        } else
#endif
        {
            for (i = 0; i < 16; i++) st32le(block + i * 4, x[i]);
            for (j = 0; j < n; j++) out[j] = in[j] ^ block[j];
        }
        out += n;
        in += n;
        len -= n;
    }
}

// ---------------- AEAD ----------------

static void poly1305_pad16(poly1305_ctx *st, size_t len) {
    static const uint8_t zeros[16] = {0};
    size_t rem = len % 16;
    if (rem) poly1305_update(st, zeros, 16 - rem);
}

static void poly1305_len(poly1305_ctx *st, size_t len) {
    uint8_t b[8];
    uint64_t v = (uint64_t)len;
    int i;
    for (i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (8 * i));
    poly1305_update(st, b, 8);
}

static void aead_tag(uint8_t tag[16], const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *ct, size_t ctlen,
                     const uint8_t *ad, size_t adlen) {
    uint8_t block[64], pkey[32];
    poly1305_ctx st;

    chacha20_block(block, key, 0, nonce);
    memcpy(pkey, block, 32);

    poly1305_init(&st, pkey);
    if (adlen) poly1305_update(&st, ad, adlen);
    poly1305_pad16(&st, adlen);
    if (ctlen) poly1305_update(&st, ct, ctlen);
    poly1305_pad16(&st, ctlen);
    poly1305_len(&st, adlen);
    poly1305_len(&st, ctlen);
    poly1305_finish(&st, tag);
}

void chacha20poly1305_seal(uint8_t *out,
                           const uint8_t key[32], const uint8_t nonce[12],
                           const uint8_t *in, size_t inlen,
                           const uint8_t *ad, size_t adlen) {
    if (inlen) chacha20_xor(out, in, inlen, key, 1, nonce);
    aead_tag(out + inlen, key, nonce, out, inlen, ad, adlen);
}

int chacha20poly1305_open(uint8_t *out,
                          const uint8_t key[32], const uint8_t nonce[12],
                          const uint8_t *in, size_t inlen,
                          const uint8_t *ad, size_t adlen) {
    uint8_t tag[16];
    size_t ctlen;

    if (inlen < CHACHA20POLY1305_TAG) return -1;
    ctlen = inlen - CHACHA20POLY1305_TAG;

    aead_tag(tag, key, nonce, in, ctlen, ad, adlen);
    if (ts_memcmp_ct(tag, in + ctlen, CHACHA20POLY1305_TAG) != 0) return -1;

    if (ctlen) chacha20_xor(out, in, ctlen, key, 1, nonce);
    return 0;
}
