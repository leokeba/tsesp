// X25519 against RFC 7748 and against the pre-25.5 ladder kept in
// x25519_ref.c. The RFC vectors pin the wire behaviour; the random
// comparison pins the field arithmetic, which is what changed.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tscrypto.h"

int x25519_ref(uint8_t out[32], const uint8_t sk[32], const uint8_t pk[32]);
void x25519_ref_base(uint8_t out[32], const uint8_t sk[32]);
void x25519_ref_clamp(uint8_t sk[32]);

static int fails;

static void hex2bin(const char *hex, uint8_t *out, size_t n) {
    size_t i;
    // A dropped digit would quietly test some other point.
    if (strlen(hex) != 2 * n) {
        printf("  FAIL test constant has %zu hex digits, want %zu: %s\n",
               strlen(hex), 2 * n, hex);
        exit(1);
    }
    for (i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void dump(const uint8_t *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) printf("%02x", b[i]);
}

static void check_vec(const char *name, const uint8_t *got, const char *want_hex) {
    uint8_t want[32];
    hex2bin(want_hex, want, 32);
    if (memcmp(got, want, 32) == 0) {
        printf("  ok   %s\n", name);
    } else {
        printf("  FAIL %s\n       got  ", name);
        dump(got, 32);
        printf("\n       want %s\n", want_hex);
        fails++;
    }
}

static void check_rc(const char *name, int got_rc, const uint8_t *got,
                     int want_rc, const char *want_hex) {
    uint8_t want[32];
    if (want_hex) hex2bin(want_hex, want, 32);
    if (got_rc == want_rc && (!want_hex || memcmp(got, want, 32) == 0)) {
        printf("  ok   %s\n", name);
    } else {
        printf("  FAIL %s: rc %d, want %d\n       got  ", name, got_rc, want_rc);
        dump(got, 32);
        printf("\n");
        fails++;
    }
}

static void set_bytes(uint8_t *b, uint8_t first, uint8_t fill, uint8_t last) {
    memset(b, fill, 32);
    b[0] = first;
    b[31] = last;
}

// Deterministic PRNG: failures must reproduce.
static uint64_t rng_state = 0x243f6a8885a308d3ULL;
static uint8_t rng_byte(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return (uint8_t)((rng_state * 0x2545f4914f6cdd1dULL) >> 56);
}

int main(void) {
    uint8_t sk[32], pk[32], out[32], out2[32];
    int rc, i;

    printf("X25519 (RFC 7748 sec 5.2, two vectors)\n");
    hex2bin("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", sk, 32);
    hex2bin("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", pk, 32);
    rc = x25519(out, sk, pk);
    check_rc("vector 1", rc, out, 0, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    hex2bin("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", sk, 32);
    hex2bin("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", pk, 32);
    rc = x25519(out, sk, pk);
    check_rc("vector 2", rc, out, 0, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");

    printf("X25519 (RFC 7748 sec 5.2, iterated)\n");
    memset(sk, 0, 32);
    sk[0] = 9;
    memcpy(pk, sk, 32);
    rc = x25519(out, sk, pk);
    check_rc("1 iteration", rc, out, 0,
             "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    {
        // Each iteration: k <- X25519(k, u), then u <- the old k.
        uint8_t k[32], u[32], next[32], old[32];
        memset(k, 0, 32);
        k[0] = 9;
        memcpy(u, k, 32);
        for (i = 0; i < 1000; i++) {
            memcpy(old, k, 32);
            if (x25519(next, k, u) != 0) {
                printf("  FAIL 1000 iterations: rejected at %d\n", i);
                fails++;
                break;
            }
            memcpy(u, old, 32);
            memcpy(k, next, 32);
        }
        if (i == 1000) check_vec("1000 iterations", k,
                                 "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    }

    printf("X25519 non-canonical inputs (RFC 7748 sec 5)\n");
    hex2bin("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", sk, 32);
    {
        uint8_t zero[32], one[32], eighteen[32], base9[32], hi[32];
        memset(zero, 0, 32);
        memset(one, 0, 32);
        one[0] = 1;
        memset(eighteen, 0, 32);
        eighteen[0] = 18;
        memset(base9, 0, 32);
        base9[0] = 9;
        memcpy(hi, base9, 32);
        hi[31] |= 0x80;  // high bit set: must be masked off

        set_bytes(pk, 0xed, 0xff, 0x7f);  // p
        rc = x25519(out, sk, pk);
        if (x25519(out2, sk, zero) != rc || memcmp(out, out2, 32) != 0) {
            printf("  FAIL p behaves as 0 (rc %d)\n", rc);
            fails++;
        } else {
            printf("  ok   p behaves as 0\n");
        }
        set_bytes(pk, 0xee, 0xff, 0x7f);  // p + 1
        rc = x25519(out, sk, pk);
        if (x25519(out2, sk, one) != rc || memcmp(out, out2, 32) != 0) {
            printf("  FAIL p+1 behaves as 1 (rc %d)\n", rc);
            fails++;
        } else {
            printf("  ok   p+1 behaves as 1\n");
        }
        set_bytes(pk, 0xff, 0xff, 0x7f);  // 2^255 - 1 = p + 18
        rc = x25519(out, sk, pk);
        if (x25519(out2, sk, eighteen) != rc || memcmp(out, out2, 32) != 0) {
            printf("  FAIL 2^255-1 behaves as 18 (rc %d)\n", rc);
            fails++;
        } else {
            printf("  ok   2^255-1 behaves as 18\n");
        }
        rc = x25519(out, sk, hi);
        if (x25519(out2, sk, base9) != rc || memcmp(out, out2, 32) != 0) {
            printf("  FAIL high-bit u behaves as u (rc %d)\n", rc);
            fails++;
        } else {
            printf("  ok   high-bit u behaves as u\n");
        }
    }

    printf("X25519 small-order points\n");
    {
        // libsodium's blocklist (crypto_scalarmult/curve25519/ref10):
        // 0, 1, two order-8 points, p-1, p, p+1.
        // A clamped scalar is a multiple of 8, so every one of them gives
        // the all-zero result that x25519() refuses.
        static const char *const small[] = {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        };
        size_t j;
        int bad = 0;
        for (j = 0; j < sizeof(small) / sizeof(small[0]); j++) {
            hex2bin(small[j], pk, 32);
            rc = x25519(out, sk, pk);
            if (rc != -1 || rc != x25519_ref(out2, sk, pk) ||
                memcmp(out, out2, 32) != 0) {
                printf("  FAIL small-order point %zu: rc %d, want -1\n", j, rc);
                bad = 1;
                fails++;
            }
        }
        if (!bad) printf("  ok   all 7 refused, as by the old ladder\n");
    }

    printf("x25519_clamp\n");
    {
        uint8_t raw[32], want[32];
        for (i = 0; i < 32; i++) {
            raw[i] = 0xff;
            want[i] = 0xff;
        }
        want[0] &= 248;
        want[31] = (want[31] & 127) | 64;
        x25519_clamp(raw);
        if (memcmp(raw, want, 32) != 0) {
            printf("  FAIL clamp\n");
            fails++;
        } else {
            printf("  ok   clamp masks low bits, sets bit 6, clears top bit\n");
        }
    }

    {
        // X25519_RANDOM_PAIRS lowers the count for sanitizer runs, where
        // the old reference ladder is slow; the default stays 100000.
        const char *env = getenv("X25519_RANDOM_PAIRS");
        int pairs = env ? atoi(env) : 100000;
        printf("Random pairs against the old ladder (%d)\n", pairs);
        int mismatches = 0;
        for (i = 0; i < pairs; i++) {
            int j;
            for (j = 0; j < 32; j++) {
                sk[j] = rng_byte();
                pk[j] = rng_byte();
            }
            rc = x25519(out, sk, pk);
            if (rc != x25519_ref(out2, sk, pk) || memcmp(out, out2, 32) != 0) {
                if (mismatches < 3) {
                    printf("  FAIL pair %d: rc %d, got ", i, rc);
                    dump(out, 32);
                    printf(" want ");
                    dump(out2, 32);
                    printf("\n");
                }
                mismatches++;
            }
            x25519_base(out, sk);
            x25519_ref_base(out2, sk);
            if (memcmp(out, out2, 32) != 0) {
                if (mismatches < 3) {
                    printf("  FAIL base pair %d\n", i);
                }
                mismatches++;
            }
        }
        if (mismatches) {
            printf("  FAIL %d mismatches\n", mismatches);
            fails++;
        } else {
            printf("  ok   %d random pairs match the old ladder\n", pairs);
        }
    }

    printf("\n%s\n", fails ? "X25519 TESTS FAILED" : "all X25519 tests passed");
    return fails ? 1 : 0;
}
