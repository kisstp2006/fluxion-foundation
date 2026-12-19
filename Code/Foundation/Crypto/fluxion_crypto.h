/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef FLUXION_CRYPTO_H
#define FLUXION_CRYPTO_H

/* Fluxion Crypto: the primitives more than one Fluxion C core needs, each
 * written once - SHA-256 and SHA-512, HMAC-SHA256 and HKDF (RFC 5869),
 * AES-256-GCM, X25519 (RFC 7748) and Ed25519 (RFC 8032).
 *
 * Every function is defined here, static inline: a core includes the header
 * and the compiler keeps what it calls. On x86 SHA-256 runs on the SHA
 * extensions and AES-GCM on AES-NI and carry-less multiplication when the
 * processor has them, which is asked once; elsewhere, and on a processor
 * without them, portable code gives the same bytes.
 *
 * Needs a compiler with 128-bit integers (GCC or Clang). Comparing secrets is
 * done in constant time; the portable AES fallback is table-free but not
 * hardened against every side channel, and is there for targets without
 * AES instructions. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fluxion_basics.h"

#if (defined(__x86_64__) || defined(__i386__)) && (FX_COMPILER_GNU || FX_COMPILER_CLANG)
# define FX_CRYPTO_X86 1
# include <cpuid.h>
# include <immintrin.h>
#else
# define FX_CRYPTO_X86 0
#endif

#define FX_CRYPTO_API static inline FX_MAYBE_UNUSED

/* ------------------------------------------------------------- bytes */

FX_CRYPTO_API uint32_t fx_crypto_load32_be(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
FX_CRYPTO_API uint64_t fx_crypto_load64_be(const uint8_t *p) {
    return (uint64_t)fx_crypto_load32_be(p) << 32 | fx_crypto_load32_be(p + 4);
}
FX_CRYPTO_API void fx_crypto_store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v;
}
FX_CRYPTO_API void fx_crypto_store64_be(uint8_t *p, uint64_t v) {
    fx_crypto_store32_be(p, (uint32_t)(v >> 32));
    fx_crypto_store32_be(p + 4, (uint32_t)v);
}
FX_CRYPTO_API uint64_t fx_crypto_load64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}
FX_CRYPTO_API void fx_crypto_store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

/* Overwritten with zeros, and not optimised away. */
FX_CRYPTO_API void fx_crypto_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* Equal or not, in the same time either way. */
FX_CRYPTO_API bool fx_crypto_equal(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= x[i] ^ y[i];
    return d == 0;
}

/* One piece of a message given in several. */
typedef struct fx_crypto_part {
    const void *bytes;
    size_t len;
} fx_crypto_part;

#if FX_CRYPTO_X86
/* What this processor has, asked once: bit 0 SHA, bit 1 AES-NI with PCLMUL. */
FX_CRYPTO_API unsigned fx_crypto_x86_features(void) {
    static volatile int known = -1;
    int have = known;
    if (have >= 0) return (unsigned)have;
    unsigned a, b, c, d;
    have = 0;
    if (__get_cpuid(1, &a, &b, &c, &d)) {
        bool ssse3 = c & (1u << 9), sse41 = c & (1u << 19), aes = c & (1u << 25), clmul = c & (1u << 1);
        if (aes && clmul && ssse3 && sse41) have |= 2;
        if (ssse3 && sse41 && __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & (1u << 29))) have |= 1;
    }
    known = have;
    return (unsigned)have;
}
#endif

/* ------------------------------------------------------------- SHA-256 */

typedef struct fx_crypto_sha256_state {
    uint32_t h[8];
    uint8_t buf[64];
    size_t fill;
    uint64_t total;
} fx_crypto_sha256_state;

#define FX_CRYPTO_ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

FX_CRYPTO_API const uint32_t *fx_crypto_sha256_k(void) {
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    return k;
}

FX_CRYPTO_API void fx_crypto_sha256_blocks_portable(uint32_t *h, const uint8_t *p, size_t blocks) {
    const uint32_t *k = fx_crypto_sha256_k();
    for (; blocks; blocks--, p += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) w[i] = fx_crypto_load32_be(p + 4 * i);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = FX_CRYPTO_ROR32(w[i - 15], 7) ^ FX_CRYPTO_ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = FX_CRYPTO_ROR32(w[i - 2], 17) ^ FX_CRYPTO_ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], x = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t t1 = x + (FX_CRYPTO_ROR32(e, 6) ^ FX_CRYPTO_ROR32(e, 11) ^ FX_CRYPTO_ROR32(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
            uint32_t t2 = (FX_CRYPTO_ROR32(a, 2) ^ FX_CRYPTO_ROR32(a, 13) ^ FX_CRYPTO_ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            x = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += x;
    }
}

#if FX_CRYPTO_X86
/* Four rounds on the SHA extensions; the message schedule rides along. */
# define FX_CRYPTO_SHA_NI_ROUNDS(g, cur, prev, next)                                                  \
    do {                                                                                              \
        __m128i t_ = _mm_add_epi32(cur, _mm_loadu_si128((const __m128i *)(k + 4 * (g))));             \
        s1 = _mm_sha256rnds2_epu32(s1, s0, t_);                                                       \
        if ((g) >= 3 && (g) <= 14) next = _mm_sha256msg2_epu32(_mm_add_epi32(next, _mm_alignr_epi8(cur, prev, 4)), cur); \
        s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32(t_, 0x0E));                             \
        if ((g) >= 1 && (g) <= 12) prev = _mm_sha256msg1_epu32(prev, cur);                           \
    } while (0)

__attribute__((target("sha,ssse3,sse4.1"))) static inline FX_MAYBE_UNUSED void fx_crypto_sha256_blocks_ni(uint32_t *h, const uint8_t *p, size_t blocks) {
    const uint32_t *k = fx_crypto_sha256_k();
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)h), 0xB1);
    __m128i s1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(h + 4)), 0x1B);
    __m128i s0 = _mm_alignr_epi8(t, s1, 8);
    s1 = _mm_blend_epi16(s1, t, 0xF0);
    for (; blocks; blocks--, p += 64) {
        __m128i save0 = s0, save1 = s1;
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)p), swap);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16)), swap);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 32)), swap);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 48)), swap);
        FX_CRYPTO_SHA_NI_ROUNDS(0, m0, m3, m1);
        FX_CRYPTO_SHA_NI_ROUNDS(1, m1, m0, m2);
        FX_CRYPTO_SHA_NI_ROUNDS(2, m2, m1, m3);
        FX_CRYPTO_SHA_NI_ROUNDS(3, m3, m2, m0);
        FX_CRYPTO_SHA_NI_ROUNDS(4, m0, m3, m1);
        FX_CRYPTO_SHA_NI_ROUNDS(5, m1, m0, m2);
        FX_CRYPTO_SHA_NI_ROUNDS(6, m2, m1, m3);
        FX_CRYPTO_SHA_NI_ROUNDS(7, m3, m2, m0);
        FX_CRYPTO_SHA_NI_ROUNDS(8, m0, m3, m1);
        FX_CRYPTO_SHA_NI_ROUNDS(9, m1, m0, m2);
        FX_CRYPTO_SHA_NI_ROUNDS(10, m2, m1, m3);
        FX_CRYPTO_SHA_NI_ROUNDS(11, m3, m2, m0);
        FX_CRYPTO_SHA_NI_ROUNDS(12, m0, m3, m1);
        FX_CRYPTO_SHA_NI_ROUNDS(13, m1, m0, m2);
        FX_CRYPTO_SHA_NI_ROUNDS(14, m2, m1, m3);
        FX_CRYPTO_SHA_NI_ROUNDS(15, m3, m2, m0);
        s0 = _mm_add_epi32(s0, save0);
        s1 = _mm_add_epi32(s1, save1);
    }
    t = _mm_shuffle_epi32(s0, 0x1B);
    s1 = _mm_shuffle_epi32(s1, 0xB1);
    _mm_storeu_si128((__m128i *)h, _mm_blend_epi16(t, s1, 0xF0));
    _mm_storeu_si128((__m128i *)(h + 4), _mm_alignr_epi8(s1, t, 8));
}
#endif

FX_CRYPTO_API void fx_crypto_sha256_blocks(uint32_t *h, const uint8_t *p, size_t blocks) {
#if FX_CRYPTO_X86
    if (fx_crypto_x86_features() & 1) {
        fx_crypto_sha256_blocks_ni(h, p, blocks);
        return;
    }
#endif
    fx_crypto_sha256_blocks_portable(h, p, blocks);
}

FX_CRYPTO_API void fx_crypto_sha256_init(fx_crypto_sha256_state *s) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, iv, sizeof iv);
    s->fill = 0, s->total = 0;
}

FX_CRYPTO_API void fx_crypto_sha256_update(fx_crypto_sha256_state *s, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    s->total += len;
    if (s->fill) {
        size_t n = 64 - s->fill < len ? 64 - s->fill : len;
        memcpy(s->buf + s->fill, p, n);
        s->fill += n, p += n, len -= n;
        if (s->fill < 64) return;
        fx_crypto_sha256_blocks(s->h, s->buf, 1);
        s->fill = 0;
    }
    if (len >= 64) fx_crypto_sha256_blocks(s->h, p, len / 64);
    p += len & ~(size_t)63, len &= 63;
    memcpy(s->buf, p, len);
    s->fill = len;
}

FX_CRYPTO_API void fx_crypto_sha256_final(fx_crypto_sha256_state *s, uint8_t out[32]) {
    uint64_t bits = s->total * 8;
    s->buf[s->fill++] = 0x80;
    if (s->fill > 56) {
        memset(s->buf + s->fill, 0, 64 - s->fill);
        fx_crypto_sha256_blocks(s->h, s->buf, 1);
        s->fill = 0;
    }
    memset(s->buf + s->fill, 0, 56 - s->fill);
    fx_crypto_store64_be(s->buf + 56, bits);
    fx_crypto_sha256_blocks(s->h, s->buf, 1);
    for (int i = 0; i < 8; i++) fx_crypto_store32_be(out + 4 * i, s->h[i]);
}

FX_CRYPTO_API void fx_crypto_sha256(uint8_t out[32], const void *data, size_t len) {
    fx_crypto_sha256_state s;
    fx_crypto_sha256_init(&s);
    fx_crypto_sha256_update(&s, data, len);
    fx_crypto_sha256_final(&s, out);
}

/* ------------------------------------------------------------- SHA-512 */

typedef struct fx_crypto_sha512_state {
    uint64_t h[8];
    uint8_t buf[128];
    size_t fill;
    uint64_t total;
} fx_crypto_sha512_state;

#define FX_CRYPTO_ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

FX_CRYPTO_API void fx_crypto_sha512_blocks(uint64_t *h, const uint8_t *p, size_t blocks) {
    static const uint64_t k[80] = {
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec, 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    };
    for (; blocks; blocks--, p += 128) {
        uint64_t w[80];
        for (int i = 0; i < 16; i++) w[i] = fx_crypto_load64_be(p + 8 * i);
        for (int i = 16; i < 80; i++) {
            uint64_t s0 = FX_CRYPTO_ROR64(w[i - 15], 1) ^ FX_CRYPTO_ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            uint64_t s1 = FX_CRYPTO_ROR64(w[i - 2], 19) ^ FX_CRYPTO_ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], x = h[7];
        for (int i = 0; i < 80; i++) {
            uint64_t t1 = x + (FX_CRYPTO_ROR64(e, 14) ^ FX_CRYPTO_ROR64(e, 18) ^ FX_CRYPTO_ROR64(e, 41)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
            uint64_t t2 = (FX_CRYPTO_ROR64(a, 28) ^ FX_CRYPTO_ROR64(a, 34) ^ FX_CRYPTO_ROR64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
            x = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += x;
    }
}

FX_CRYPTO_API void fx_crypto_sha512_init(fx_crypto_sha512_state *s) {
    static const uint64_t iv[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                                   0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};
    memcpy(s->h, iv, sizeof iv);
    s->fill = 0, s->total = 0;
}

FX_CRYPTO_API void fx_crypto_sha512_update(fx_crypto_sha512_state *s, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    s->total += len;
    if (s->fill) {
        size_t n = 128 - s->fill < len ? 128 - s->fill : len;
        memcpy(s->buf + s->fill, p, n);
        s->fill += n, p += n, len -= n;
        if (s->fill < 128) return;
        fx_crypto_sha512_blocks(s->h, s->buf, 1);
        s->fill = 0;
    }
    if (len >= 128) fx_crypto_sha512_blocks(s->h, p, len / 128);
    p += len & ~(size_t)127, len &= 127;
    memcpy(s->buf, p, len);
    s->fill = len;
}

FX_CRYPTO_API void fx_crypto_sha512_final(fx_crypto_sha512_state *s, uint8_t out[64]) {
    s->buf[s->fill++] = 0x80;
    if (s->fill > 112) {
        memset(s->buf + s->fill, 0, 128 - s->fill);
        fx_crypto_sha512_blocks(s->h, s->buf, 1);
        s->fill = 0;
    }
    memset(s->buf + s->fill, 0, 120 - s->fill);
    fx_crypto_store64_be(s->buf + 120, s->total * 8);
    fx_crypto_sha512_blocks(s->h, s->buf, 1);
    for (int i = 0; i < 8; i++) fx_crypto_store64_be(out + 8 * i, s->h[i]);
}

FX_CRYPTO_API void fx_crypto_sha512_parts(uint8_t out[64], const fx_crypto_part *parts, size_t count) {
    fx_crypto_sha512_state s;
    fx_crypto_sha512_init(&s);
    for (size_t i = 0; i < count; i++) fx_crypto_sha512_update(&s, parts[i].bytes, parts[i].len);
    fx_crypto_sha512_final(&s, out);
}

/* ------------------------------------------------------------- HMAC, HKDF */

typedef struct fx_crypto_hmac_sha256_state {
    fx_crypto_sha256_state inner, outer;
} fx_crypto_hmac_sha256_state;

FX_CRYPTO_API void fx_crypto_hmac_sha256_init(fx_crypto_hmac_sha256_state *m, const void *key, size_t key_len) {
    uint8_t k[64] = {0}, pad[64];
    if (key_len > 64) fx_crypto_sha256(k, key, key_len);
    else if (key_len) memcpy(k, key, key_len);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    fx_crypto_sha256_init(&m->inner);
    fx_crypto_sha256_update(&m->inner, pad, 64);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    fx_crypto_sha256_init(&m->outer);
    fx_crypto_sha256_update(&m->outer, pad, 64);
    fx_crypto_wipe(k, sizeof k);
    fx_crypto_wipe(pad, sizeof pad);
}

FX_CRYPTO_API void fx_crypto_hmac_sha256_update(fx_crypto_hmac_sha256_state *m, const void *data, size_t len) {
    fx_crypto_sha256_update(&m->inner, data, len);
}

FX_CRYPTO_API void fx_crypto_hmac_sha256_final(fx_crypto_hmac_sha256_state *m, uint8_t out[32]) {
    uint8_t inner[32];
    fx_crypto_sha256_final(&m->inner, inner);
    fx_crypto_sha256_update(&m->outer, inner, 32);
    fx_crypto_sha256_final(&m->outer, out);
    fx_crypto_wipe(inner, sizeof inner);
    fx_crypto_wipe(m, sizeof *m);
}

FX_CRYPTO_API void fx_crypto_hmac_sha256(uint8_t out[32], const void *key, size_t key_len, const void *data, size_t len) {
    fx_crypto_hmac_sha256_state m;
    fx_crypto_hmac_sha256_init(&m, key, key_len);
    fx_crypto_hmac_sha256_update(&m, data, len);
    fx_crypto_hmac_sha256_final(&m, out);
}

/* HKDF-Extract: the pseudo-random key drawn from salt and input key material. */
FX_CRYPTO_API void fx_crypto_hkdf_sha256_extract(uint8_t prk[32], const void *salt, size_t salt_len, const void *ikm, size_t ikm_len) {
    fx_crypto_hmac_sha256(prk, salt, salt_len, ikm, ikm_len);
}

/* HKDF-Expand: out_len bytes (at most 255 * 32) for what info names. */
FX_CRYPTO_API void fx_crypto_hkdf_sha256_expand(uint8_t *out, size_t out_len, const uint8_t prk[32], const void *info, size_t info_len) {
    uint8_t t[32];
    size_t t_len = 0;
    for (uint8_t counter = 1; out_len; counter++) {
        fx_crypto_hmac_sha256_state m;
        fx_crypto_hmac_sha256_init(&m, prk, 32);
        fx_crypto_hmac_sha256_update(&m, t, t_len);
        fx_crypto_hmac_sha256_update(&m, info, info_len);
        fx_crypto_hmac_sha256_update(&m, &counter, 1);
        fx_crypto_hmac_sha256_final(&m, t);
        t_len = 32;
        size_t n = out_len < 32 ? out_len : 32;
        memcpy(out, t, n);
        out += n, out_len -= n;
    }
    fx_crypto_wipe(t, sizeof t);
}

/* ------------------------------------------------------------- AES-256-GCM */

/* A key ready to seal and open with: the round keys, and the powers of the
 * hash key GHASH multiplies by, in whichever form this processor uses. */
typedef struct fx_crypto_aes_gcm {
    uint8_t round_keys[15][16];
    uint8_t h[4][16];
    bool hardware;
} fx_crypto_aes_gcm;

FX_CRYPTO_API const uint8_t *fx_crypto_aes_sbox(void) {
    static const uint8_t s[256] = {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
    };
    return s;
}

/* The key schedule (FIPS 197, 5.2), the same bytes whichever code uses it. */
FX_CRYPTO_API void fx_crypto_aes256_expand(uint8_t rk[15][16], const uint8_t key[32]) {
    const uint8_t *sbox = fx_crypto_aes_sbox();
    uint8_t *w = &rk[0][0], rcon = 1;
    memcpy(w, key, 32);
    for (int i = 8; i < 60; i++) {
        uint8_t t[4];
        memcpy(t, w + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            uint8_t first = t[0];
            t[0] = sbox[t[1]] ^ rcon, t[1] = sbox[t[2]], t[2] = sbox[t[3]], t[3] = sbox[first];
            rcon = (uint8_t)(rcon << 1 ^ (rcon >> 7) * 0x1b);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; j++) t[j] = sbox[t[j]];
        }
        for (int j = 0; j < 4; j++) w[4 * i + j] = w[4 * (i - 8) + j] ^ t[j];
    }
}

FX_CRYPTO_API uint8_t fx_crypto_xtime(uint8_t x) { return (uint8_t)(x << 1 ^ (x >> 7) * 0x1b); }

/* One block, a byte at a time: the fallback. */
FX_CRYPTO_API void fx_crypto_aes256_block_portable(const uint8_t rk[15][16], const uint8_t in[16], uint8_t out[16]) {
    const uint8_t *sbox = fx_crypto_aes_sbox();
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[0][i];
    for (int round = 1; round <= 14; round++) {
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++) t[4 * c + r] = sbox[s[4 * ((c + r) & 3) + r]];
        if (round < 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t *col = t + 4 * c, a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3], all = a0 ^ a1 ^ a2 ^ a3;
                col[0] ^= all ^ fx_crypto_xtime(a0 ^ a1);
                col[1] ^= all ^ fx_crypto_xtime(a1 ^ a2);
                col[2] ^= all ^ fx_crypto_xtime(a2 ^ a3);
                col[3] ^= all ^ fx_crypto_xtime(a3 ^ a0);
            }
        }
        for (int i = 0; i < 16; i++) s[i] = t[i] ^ rk[round][i];
    }
    memcpy(out, s, 16);
}

/* GF(2^128) as GCM has it, a bit at a time: the fallback. x and y are blocks
 * as they are written. */
FX_CRYPTO_API void fx_crypto_gf128_mul_portable(uint8_t x[16], const uint8_t y[16]) {
    uint64_t zh = 0, zl = 0, vh = fx_crypto_load64_be(y), vl = fx_crypto_load64_be(y + 8);
    for (int i = 0; i < 128; i++) {
        uint64_t bit = (uint64_t)((x[i >> 3] >> (7 - (i & 7))) & 1), mask = 0 - bit;
        zh ^= vh & mask, zl ^= vl & mask;
        uint64_t lsb = vl & 1;
        vl = vl >> 1 | vh << 63;
        vh = vh >> 1 ^ ((0 - lsb) & 0xe100000000000000ULL);
    }
    fx_crypto_store64_be(x, zh);
    fx_crypto_store64_be(x + 8, zl);
}

#if FX_CRYPTO_X86
# define FX_CRYPTO_AESNI __attribute__((target("aes,pclmul,ssse3,sse4.1"))) static inline FX_MAYBE_UNUSED

FX_CRYPTO_AESNI __m128i fx_crypto_bswap128(__m128i x) {
    return _mm_shuffle_epi8(x, _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
}

/* The 256-bit carry-less product of a and b, unreduced. */
FX_CRYPTO_AESNI void fx_crypto_clmul(__m128i a, __m128i b, __m128i *lo, __m128i *hi) {
    __m128i l = _mm_clmulepi64_si128(a, b, 0x00), h = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i m = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x10), _mm_clmulepi64_si128(a, b, 0x01));
    *lo = _mm_xor_si128(*lo, _mm_xor_si128(l, _mm_slli_si128(m, 8)));
    *hi = _mm_xor_si128(*hi, _mm_xor_si128(h, _mm_srli_si128(m, 8)));
}

/* The product reduced mod the GCM polynomial, in the bit-reflected form
 * (Intel's carry-less multiplication white paper, algorithm 5). */
FX_CRYPTO_AESNI __m128i fx_crypto_gf128_reduce(__m128i lo, __m128i hi) {
    __m128i c1 = _mm_srli_epi32(lo, 31), c2 = _mm_srli_epi32(hi, 31);
    lo = _mm_slli_epi32(lo, 1), hi = _mm_slli_epi32(hi, 1);
    hi = _mm_or_si128(_mm_or_si128(hi, _mm_slli_si128(c2, 4)), _mm_srli_si128(c1, 12));
    lo = _mm_or_si128(lo, _mm_slli_si128(c1, 4));
    __m128i a = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi32(lo, 31), _mm_slli_epi32(lo, 30)), _mm_slli_epi32(lo, 25));
    __m128i carried = _mm_srli_si128(a, 4);
    lo = _mm_xor_si128(lo, _mm_slli_si128(a, 12));
    __m128i b = _mm_xor_si128(_mm_xor_si128(_mm_srli_epi32(lo, 1), _mm_srli_epi32(lo, 2)), _mm_srli_epi32(lo, 7));
    return _mm_xor_si128(hi, _mm_xor_si128(lo, _mm_xor_si128(b, carried)));
}

FX_CRYPTO_AESNI __m128i fx_crypto_gf128_mul(__m128i a, __m128i b) {
    __m128i lo = _mm_setzero_si128(), hi = _mm_setzero_si128();
    fx_crypto_clmul(a, b, &lo, &hi);
    return fx_crypto_gf128_reduce(lo, hi);
}

FX_CRYPTO_AESNI __m128i fx_crypto_aes256_ni(const uint8_t rk[15][16], __m128i b) {
    b = _mm_xor_si128(b, _mm_loadu_si128((const __m128i *)rk[0]));
    for (int r = 1; r < 14; r++) b = _mm_aesenc_si128(b, _mm_loadu_si128((const __m128i *)rk[r]));
    return _mm_aesenclast_si128(b, _mm_loadu_si128((const __m128i *)rk[14]));
}

FX_CRYPTO_AESNI void fx_crypto_aes_gcm_init_ni(fx_crypto_aes_gcm *k) {
    __m128i h = fx_crypto_bswap128(fx_crypto_aes256_ni(k->round_keys, _mm_setzero_si128())), p = h;
    for (int i = 0; i < 4; i++) {
        _mm_storeu_si128((__m128i *)k->h[i], p);
        p = fx_crypto_gf128_mul(p, h);
    }
}

/* GHASH over the associated data, then the ciphertext, then the lengths;
 * four blocks to a reduction. */
FX_CRYPTO_AESNI __m128i fx_crypto_ghash_ni(const fx_crypto_aes_gcm *k, __m128i x, const uint8_t *p, size_t len) {
    const __m128i h1 = _mm_loadu_si128((const __m128i *)k->h[0]), h2 = _mm_loadu_si128((const __m128i *)k->h[1]);
    const __m128i h3 = _mm_loadu_si128((const __m128i *)k->h[2]), h4 = _mm_loadu_si128((const __m128i *)k->h[3]);
    for (; len >= 64; p += 64, len -= 64) {
        __m128i lo = _mm_setzero_si128(), hi = _mm_setzero_si128();
        fx_crypto_clmul(_mm_xor_si128(x, fx_crypto_bswap128(_mm_loadu_si128((const __m128i *)p))), h4, &lo, &hi);
        fx_crypto_clmul(fx_crypto_bswap128(_mm_loadu_si128((const __m128i *)(p + 16))), h3, &lo, &hi);
        fx_crypto_clmul(fx_crypto_bswap128(_mm_loadu_si128((const __m128i *)(p + 32))), h2, &lo, &hi);
        fx_crypto_clmul(fx_crypto_bswap128(_mm_loadu_si128((const __m128i *)(p + 48))), h1, &lo, &hi);
        x = fx_crypto_gf128_reduce(lo, hi);
    }
    for (; len; ) {
        uint8_t block[16] = {0};
        size_t n = len < 16 ? len : 16;
        memcpy(block, p, n);
        x = fx_crypto_gf128_mul(_mm_xor_si128(x, fx_crypto_bswap128(_mm_loadu_si128((const __m128i *)block))), h1);
        p += n, len -= n;
    }
    return x;
}

/* CTR from the counter block after J0, eight blocks at a time; out may be in. */
FX_CRYPTO_AESNI void fx_crypto_ctr_ni(const fx_crypto_aes_gcm *k, const uint8_t nonce[12], uint8_t *out, const uint8_t *in, size_t len) {
    uint8_t j[16];
    memcpy(j, nonce, 12);
    j[12] = 0, j[13] = 0, j[14] = 0, j[15] = 2;
    __m128i ctr = fx_crypto_bswap128(_mm_loadu_si128((const __m128i *)j)), one = _mm_set_epi32(0, 0, 0, 1);
    for (; len >= 128; in += 128, out += 128, len -= 128) {
        __m128i b[8];
        for (int i = 0; i < 8; i++) {
            b[i] = _mm_xor_si128(fx_crypto_bswap128(ctr), _mm_loadu_si128((const __m128i *)k->round_keys[0]));
            ctr = _mm_add_epi32(ctr, one);
        }
        for (int r = 1; r < 14; r++) {
            __m128i key = _mm_loadu_si128((const __m128i *)k->round_keys[r]);
            for (int i = 0; i < 8; i++) b[i] = _mm_aesenc_si128(b[i], key);
        }
        __m128i last = _mm_loadu_si128((const __m128i *)k->round_keys[14]);
        for (int i = 0; i < 8; i++)
            _mm_storeu_si128((__m128i *)(out + 16 * i), _mm_xor_si128(_mm_aesenclast_si128(b[i], last), _mm_loadu_si128((const __m128i *)(in + 16 * i))));
    }
    for (; len; ) {
        uint8_t stream[16];
        _mm_storeu_si128((__m128i *)stream, fx_crypto_aes256_ni(k->round_keys, fx_crypto_bswap128(ctr)));
        ctr = _mm_add_epi32(ctr, one);
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) out[i] = in[i] ^ stream[i];
        in += n, out += n, len -= n;
    }
}

FX_CRYPTO_AESNI void fx_crypto_gcm_tag_ni(const fx_crypto_aes_gcm *k, const uint8_t nonce[12], const uint8_t *ad, size_t ad_len,
                                           const uint8_t *sealed, size_t len, uint8_t tag[16]) {
    __m128i x = fx_crypto_ghash_ni(k, _mm_setzero_si128(), ad, ad_len);
    x = fx_crypto_ghash_ni(k, x, sealed, len);
    uint8_t lengths[16], j[16];
    fx_crypto_store64_be(lengths, (uint64_t)ad_len * 8);
    fx_crypto_store64_be(lengths + 8, (uint64_t)len * 8);
    x = fx_crypto_ghash_ni(k, x, lengths, 16);
    memcpy(j, nonce, 12);
    j[12] = 0, j[13] = 0, j[14] = 0, j[15] = 1;
    __m128i mask = fx_crypto_aes256_ni(k->round_keys, _mm_loadu_si128((const __m128i *)j));
    _mm_storeu_si128((__m128i *)tag, _mm_xor_si128(fx_crypto_bswap128(x), mask));
}
#endif

FX_CRYPTO_API void fx_crypto_aes_gcm_init(fx_crypto_aes_gcm *k, const uint8_t key[32]) {
    fx_crypto_aes256_expand(k->round_keys, key);
#if FX_CRYPTO_X86
    k->hardware = (fx_crypto_x86_features() & 2) != 0;
    if (k->hardware) {
        fx_crypto_aes_gcm_init_ni(k);
        return;
    }
#else
    k->hardware = false;
#endif
    uint8_t zero[16] = {0};
    fx_crypto_aes256_block_portable(k->round_keys, zero, k->h[0]);
}

FX_CRYPTO_API void fx_crypto_ctr_portable(const fx_crypto_aes_gcm *k, const uint8_t nonce[12], uint8_t *out, const uint8_t *in, size_t len) {
    uint8_t j[16], stream[16];
    memcpy(j, nonce, 12);
    for (uint32_t counter = 2; len; counter++) {
        fx_crypto_store32_be(j + 12, counter);
        fx_crypto_aes256_block_portable(k->round_keys, j, stream);
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) out[i] = in[i] ^ stream[i];
        in += n, out += n, len -= n;
    }
}

FX_CRYPTO_API void fx_crypto_ghash_portable(const fx_crypto_aes_gcm *k, uint8_t x[16], const uint8_t *p, size_t len) {
    for (; len; ) {
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) x[i] ^= p[i];
        fx_crypto_gf128_mul_portable(x, k->h[0]);
        p += n, len -= n;
    }
}

FX_CRYPTO_API void fx_crypto_gcm_tag(const fx_crypto_aes_gcm *k, const uint8_t nonce[12], const uint8_t *ad, size_t ad_len,
                                     const uint8_t *sealed, size_t len, uint8_t tag[16]) {
#if FX_CRYPTO_X86
    if (k->hardware) {
        fx_crypto_gcm_tag_ni(k, nonce, ad, ad_len, sealed, len, tag);
        return;
    }
#endif
    uint8_t x[16] = {0}, lengths[16], j[16];
    fx_crypto_ghash_portable(k, x, ad, ad_len);
    fx_crypto_ghash_portable(k, x, sealed, len);
    fx_crypto_store64_be(lengths, (uint64_t)ad_len * 8);
    fx_crypto_store64_be(lengths + 8, (uint64_t)len * 8);
    fx_crypto_ghash_portable(k, x, lengths, 16);
    memcpy(j, nonce, 12);
    j[12] = 0, j[13] = 0, j[14] = 0, j[15] = 1;
    fx_crypto_aes256_block_portable(k->round_keys, j, tag);
    for (int i = 0; i < 16; i++) tag[i] ^= x[i];
}

FX_CRYPTO_API void fx_crypto_ctr(const fx_crypto_aes_gcm *k, const uint8_t nonce[12], uint8_t *out, const uint8_t *in, size_t len) {
#if FX_CRYPTO_X86
    if (k->hardware) {
        fx_crypto_ctr_ni(k, nonce, out, in, len);
        return;
    }
#endif
    fx_crypto_ctr_portable(k, nonce, out, in, len);
}

/* Seal len bytes of in into out (which may be in), and the tag over them and
 * the associated data. */
FX_CRYPTO_API void fx_crypto_aes_gcm_seal(const fx_crypto_aes_gcm *k, uint8_t *out, uint8_t tag[16], const uint8_t *in, size_t len,
                                          const void *ad, size_t ad_len, const uint8_t nonce[12]) {
    fx_crypto_ctr(k, nonce, out, in, len);
    fx_crypto_gcm_tag(k, nonce, (const uint8_t *)ad, ad_len, out, len, tag);
}

/* Open what seal made; false, and out untouched, when the tag does not match. */
FX_CRYPTO_API bool fx_crypto_aes_gcm_open(const fx_crypto_aes_gcm *k, uint8_t *out, const uint8_t tag[16], const uint8_t *in, size_t len,
                                          const void *ad, size_t ad_len, const uint8_t nonce[12]) {
    uint8_t want[16];
    fx_crypto_gcm_tag(k, nonce, (const uint8_t *)ad, ad_len, in, len, want);
    if (!fx_crypto_equal(want, tag, 16)) return false;
    fx_crypto_ctr(k, nonce, out, in, len);
    return true;
}

/* ------------------------------------------------------------- Curve25519 */

typedef unsigned __int128 fx_crypto_u128;
/* A field element mod 2^255 - 19: five limbs of 51 bits. */
typedef uint64_t fx_crypto_fe[5];
#define FX_CRYPTO_FE_MASK 0x7ffffffffffffULL

FX_CRYPTO_API void fx_crypto_fe_add(fx_crypto_fe o, const fx_crypto_fe a, const fx_crypto_fe b) {
    for (int i = 0; i < 5; i++) o[i] = a[i] + b[i];
}
/* a - b, 4p added first so no limb goes below zero. */
FX_CRYPTO_API void fx_crypto_fe_sub(fx_crypto_fe o, const fx_crypto_fe a, const fx_crypto_fe b) {
    o[0] = a[0] + 0x1fffffffffffb4 - b[0];
    for (int i = 1; i < 5; i++) o[i] = a[i] + 0x1ffffffffffffc - b[i];
}

FX_CRYPTO_API void fx_crypto_fe_carry(fx_crypto_fe o, fx_crypto_u128 t0, fx_crypto_u128 t1, fx_crypto_u128 t2, fx_crypto_u128 t3, fx_crypto_u128 t4) {
    uint64_t c;
    t1 += (uint64_t)(t0 >> 51), o[0] = (uint64_t)t0 & FX_CRYPTO_FE_MASK;
    t2 += (uint64_t)(t1 >> 51), o[1] = (uint64_t)t1 & FX_CRYPTO_FE_MASK;
    t3 += (uint64_t)(t2 >> 51), o[2] = (uint64_t)t2 & FX_CRYPTO_FE_MASK;
    t4 += (uint64_t)(t3 >> 51), o[3] = (uint64_t)t3 & FX_CRYPTO_FE_MASK;
    c = (uint64_t)(t4 >> 51), o[4] = (uint64_t)t4 & FX_CRYPTO_FE_MASK;
    o[0] += c * 19;
    o[1] += o[0] >> 51, o[0] &= FX_CRYPTO_FE_MASK;
}

FX_CRYPTO_API void fx_crypto_fe_mul(fx_crypto_fe o, const fx_crypto_fe a, const fx_crypto_fe b) {
    typedef fx_crypto_u128 w;
    uint64_t b1 = b[1] * 19, b2 = b[2] * 19, b3 = b[3] * 19, b4 = b[4] * 19;
    w t0 = (w)a[0] * b[0] + (w)a[1] * b4 + (w)a[2] * b3 + (w)a[3] * b2 + (w)a[4] * b1;
    w t1 = (w)a[0] * b[1] + (w)a[1] * b[0] + (w)a[2] * b4 + (w)a[3] * b3 + (w)a[4] * b2;
    w t2 = (w)a[0] * b[2] + (w)a[1] * b[1] + (w)a[2] * b[0] + (w)a[3] * b4 + (w)a[4] * b3;
    w t3 = (w)a[0] * b[3] + (w)a[1] * b[2] + (w)a[2] * b[1] + (w)a[3] * b[0] + (w)a[4] * b4;
    w t4 = (w)a[0] * b[4] + (w)a[1] * b[3] + (w)a[2] * b[2] + (w)a[3] * b[1] + (w)a[4] * b[0];
    fx_crypto_fe_carry(o, t0, t1, t2, t3, t4);
}

FX_CRYPTO_API void fx_crypto_fe_sq(fx_crypto_fe o, const fx_crypto_fe a) {
    typedef fx_crypto_u128 w;
    uint64_t d0 = a[0] * 2, d1 = a[1] * 2, d2 = a[2] * 2 * 19, d4 = a[4] * 19, d3 = a[3] * 19;
    w t0 = (w)a[0] * a[0] + (w)d4 * d1 + (w)d2 * a[3];
    w t1 = (w)d0 * a[1] + (w)d4 * (a[2] * 2) + (w)d3 * a[3];
    w t2 = (w)d0 * a[2] + (w)a[1] * a[1] + (w)d4 * (a[3] * 2);
    w t3 = (w)d0 * a[3] + (w)d1 * a[2] + (w)d4 * a[4];
    w t4 = (w)d0 * a[4] + (w)d1 * a[3] + (w)a[2] * a[2];
    fx_crypto_fe_carry(o, t0, t1, t2, t3, t4);
}

FX_CRYPTO_API void fx_crypto_fe_sqn(fx_crypto_fe o, const fx_crypto_fe a, int n) {
    fx_crypto_fe_sq(o, a);
    while (--n) fx_crypto_fe_sq(o, o);
}

FX_CRYPTO_API void fx_crypto_fe_mul_small(fx_crypto_fe o, const fx_crypto_fe a, uint64_t k) {
    typedef fx_crypto_u128 w;
    fx_crypto_fe_carry(o, (w)a[0] * k, (w)a[1] * k, (w)a[2] * k, (w)a[3] * k, (w)a[4] * k);
}

/* z^(2^250 - 1), and z^11, the two ends of both exponentiations below. */
FX_CRYPTO_API void fx_crypto_fe_pow_250(fx_crypto_fe o, fx_crypto_fe z11, const fx_crypto_fe z) {
    fx_crypto_fe z2, z9, a, b, c, t;
    fx_crypto_fe_sq(z2, z);
    fx_crypto_fe_sqn(t, z2, 2);
    fx_crypto_fe_mul(z9, t, z);
    fx_crypto_fe_mul(z11, z9, z2);
    fx_crypto_fe_sq(t, z11);
    fx_crypto_fe_mul(a, t, z9);         /* 2^5 - 1 */
    fx_crypto_fe_sqn(t, a, 5);
    fx_crypto_fe_mul(a, t, a);          /* 2^10 - 1 */
    fx_crypto_fe_sqn(t, a, 10);
    fx_crypto_fe_mul(b, t, a);          /* 2^20 - 1 */
    fx_crypto_fe_sqn(t, b, 20);
    fx_crypto_fe_mul(t, t, b);          /* 2^40 - 1 */
    fx_crypto_fe_sqn(t, t, 10);
    fx_crypto_fe_mul(b, t, a);          /* 2^50 - 1 */
    fx_crypto_fe_sqn(t, b, 50);
    fx_crypto_fe_mul(c, t, b);          /* 2^100 - 1 */
    fx_crypto_fe_sqn(t, c, 100);
    fx_crypto_fe_mul(t, t, c);          /* 2^200 - 1 */
    fx_crypto_fe_sqn(t, t, 50);
    fx_crypto_fe_mul(o, t, b);          /* 2^250 - 1 */
}

/* z^(p - 2): the inverse. */
FX_CRYPTO_API void fx_crypto_fe_invert(fx_crypto_fe o, const fx_crypto_fe z) {
    fx_crypto_fe t, z11;
    fx_crypto_fe_pow_250(t, z11, z);
    fx_crypto_fe_sqn(t, t, 5);
    fx_crypto_fe_mul(o, t, z11);
}

/* z^((p - 5) / 8), the heart of a square root. */
FX_CRYPTO_API void fx_crypto_fe_pow22523(fx_crypto_fe o, const fx_crypto_fe z) {
    fx_crypto_fe t, z11;
    fx_crypto_fe_pow_250(t, z11, z);
    fx_crypto_fe_sqn(t, t, 2);
    fx_crypto_fe_mul(o, t, z);
}

FX_CRYPTO_API void fx_crypto_fe_from_bytes(fx_crypto_fe o, const uint8_t s[32]) {
    uint64_t a = fx_crypto_load64_le(s), b = fx_crypto_load64_le(s + 8), c = fx_crypto_load64_le(s + 16), d = fx_crypto_load64_le(s + 24);
    o[0] = a & FX_CRYPTO_FE_MASK;
    o[1] = ((a >> 51) | (b << 13)) & FX_CRYPTO_FE_MASK;
    o[2] = ((b >> 38) | (c << 26)) & FX_CRYPTO_FE_MASK;
    o[3] = ((c >> 25) | (d << 39)) & FX_CRYPTO_FE_MASK;
    o[4] = (d >> 12) & FX_CRYPTO_FE_MASK; /* the top bit is not the number's */
}

FX_CRYPTO_API void fx_crypto_fe_to_bytes(uint8_t s[32], const fx_crypto_fe a) {
    uint64_t t[5], c;
    memcpy(t, a, sizeof t);
    for (int pass = 0; pass < 2; pass++) {
        c = t[0] >> 51, t[0] &= FX_CRYPTO_FE_MASK, t[1] += c;
        c = t[1] >> 51, t[1] &= FX_CRYPTO_FE_MASK, t[2] += c;
        c = t[2] >> 51, t[2] &= FX_CRYPTO_FE_MASK, t[3] += c;
        c = t[3] >> 51, t[3] &= FX_CRYPTO_FE_MASK, t[4] += c;
        c = t[4] >> 51, t[4] &= FX_CRYPTO_FE_MASK, t[0] += c * 19;
    }
    /* t is below 2p: subtract p where it is not below it. */
    c = (t[0] + 19) >> 51;
    c = (t[1] + c) >> 51;
    c = (t[2] + c) >> 51;
    c = (t[3] + c) >> 51;
    c = (t[4] + c) >> 51;
    t[0] += 19 * c;
    c = t[0] >> 51, t[0] &= FX_CRYPTO_FE_MASK, t[1] += c;
    c = t[1] >> 51, t[1] &= FX_CRYPTO_FE_MASK, t[2] += c;
    c = t[2] >> 51, t[2] &= FX_CRYPTO_FE_MASK, t[3] += c;
    c = t[3] >> 51, t[3] &= FX_CRYPTO_FE_MASK, t[4] += c;
    t[4] &= FX_CRYPTO_FE_MASK;
    fx_crypto_store64_le(s, t[0] | (t[1] << 51));
    fx_crypto_store64_le(s + 8, (t[1] >> 13) | (t[2] << 38));
    fx_crypto_store64_le(s + 16, (t[2] >> 26) | (t[3] << 25));
    fx_crypto_store64_le(s + 24, (t[3] >> 39) | (t[4] << 12));
}

FX_CRYPTO_API void fx_crypto_fe_cswap(fx_crypto_fe a, fx_crypto_fe b, uint64_t swap) {
    uint64_t m = 0 - swap;
    for (int i = 0; i < 5; i++) {
        uint64_t x = m & (a[i] ^ b[i]);
        a[i] ^= x, b[i] ^= x;
    }
}

/* The Montgomery ladder: the clamped scalar times the point with x-coordinate
 * point; the base point is {9}. */
FX_CRYPTO_API void fx_crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t k[32];
    memcpy(k, scalar, 32);
    k[0] &= 248, k[31] &= 127, k[31] |= 64;
    fx_crypto_fe x1, x2 = {1}, z2 = {0}, x3, z3 = {1}, a, aa, b, bb, e, c, d, da, cb;
    fx_crypto_fe_from_bytes(x1, point);
    memcpy(x3, x1, sizeof x1);
    uint64_t swap = 0;
    for (int t = 254; t >= 0; t--) {
        uint64_t bit = (k[t >> 3] >> (t & 7)) & 1;
        swap ^= bit;
        fx_crypto_fe_cswap(x2, x3, swap);
        fx_crypto_fe_cswap(z2, z3, swap);
        swap = bit;
        fx_crypto_fe_add(a, x2, z2);
        fx_crypto_fe_sub(b, x2, z2);
        fx_crypto_fe_add(c, x3, z3);
        fx_crypto_fe_sub(d, x3, z3);
        fx_crypto_fe_sq(aa, a);
        fx_crypto_fe_sq(bb, b);
        fx_crypto_fe_mul(da, d, a);
        fx_crypto_fe_mul(cb, c, b);
        fx_crypto_fe_sub(e, aa, bb);
        fx_crypto_fe_add(x3, da, cb);
        fx_crypto_fe_sq(x3, x3);
        fx_crypto_fe_sub(z3, da, cb);
        fx_crypto_fe_sq(z3, z3);
        fx_crypto_fe_mul(z3, z3, x1);
        fx_crypto_fe_mul(x2, aa, bb);
        fx_crypto_fe_mul_small(z2, e, 121665);
        fx_crypto_fe_add(z2, z2, aa);
        fx_crypto_fe_mul(z2, z2, e);
    }
    fx_crypto_fe_cswap(x2, x3, swap);
    fx_crypto_fe_cswap(z2, z3, swap);
    fx_crypto_fe_invert(z2, z2);
    fx_crypto_fe_mul(x2, x2, z2);
    fx_crypto_fe_to_bytes(out, x2);
    fx_crypto_wipe(k, sizeof k);
}

/* ------------------------------------------------------------- Ed25519 */

/* A point of the twisted Edwards curve, in extended coordinates. */
typedef struct fx_crypto_ge {
    fx_crypto_fe x, y, z, t;
} fx_crypto_ge;

FX_CRYPTO_API void fx_crypto_fe_constant(fx_crypto_fe o, int which) {
    static const uint8_t bytes[3][32] = {
        /* d = -121665 / 121666 */
        {0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
         0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52},
        /* 2d */
        {0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
         0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24},
        /* sqrt(-1) */
        {0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
         0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b},
    };
    fx_crypto_fe_from_bytes(o, bytes[which]);
}

FX_CRYPTO_API bool fx_crypto_fe_is_zero(const fx_crypto_fe a) {
    uint8_t s[32], zero[32] = {0};
    fx_crypto_fe_to_bytes(s, a);
    return fx_crypto_equal(s, zero, 32);
}

FX_CRYPTO_API void fx_crypto_ge_identity(fx_crypto_ge *p) {
    memset(p, 0, sizeof *p);
    p->y[0] = 1, p->z[0] = 1;
}

/* p + q (add-2008-hwcd-3); o may be either. */
FX_CRYPTO_API void fx_crypto_ge_add(fx_crypto_ge *o, const fx_crypto_ge *p, const fx_crypto_ge *q) {
    fx_crypto_fe a, b, c, d, e, f, g, h, t, d2;
    fx_crypto_fe_constant(d2, 1);
    fx_crypto_fe_sub(a, p->y, p->x);
    fx_crypto_fe_sub(t, q->y, q->x);
    fx_crypto_fe_mul(a, a, t);
    fx_crypto_fe_add(b, p->y, p->x);
    fx_crypto_fe_add(t, q->y, q->x);
    fx_crypto_fe_mul(b, b, t);
    fx_crypto_fe_mul(c, p->t, q->t);
    fx_crypto_fe_mul(c, c, d2);
    fx_crypto_fe_mul(d, p->z, q->z);
    fx_crypto_fe_add(d, d, d);
    fx_crypto_fe_sub(e, b, a);
    fx_crypto_fe_sub(f, d, c);
    fx_crypto_fe_add(g, d, c);
    fx_crypto_fe_add(h, b, a);
    fx_crypto_fe_mul(o->x, e, f);
    fx_crypto_fe_mul(o->y, g, h);
    fx_crypto_fe_mul(o->t, e, h);
    fx_crypto_fe_mul(o->z, f, g);
}

/* 2p (dbl-2008-hwcd, a = -1). */
FX_CRYPTO_API void fx_crypto_ge_double(fx_crypto_ge *o, const fx_crypto_ge *p) {
    fx_crypto_fe a, b, c, e, f, g, h, zero = {0};
    fx_crypto_fe_sq(a, p->x);
    fx_crypto_fe_sq(b, p->y);
    fx_crypto_fe_sq(c, p->z);
    fx_crypto_fe_add(c, c, c);
    fx_crypto_fe_add(e, p->x, p->y);
    fx_crypto_fe_sq(e, e);
    fx_crypto_fe_sub(e, e, a);
    fx_crypto_fe_sub(e, e, b);
    fx_crypto_fe_sub(h, zero, a);       /* D = -A */
    fx_crypto_fe_add(g, h, b);          /* G = D + B */
    fx_crypto_fe_sub(f, g, c);          /* F = G - C */
    fx_crypto_fe_sub(h, h, b);          /* H = D - B */
    fx_crypto_fe_mul(o->x, e, f);
    fx_crypto_fe_mul(o->y, g, h);
    fx_crypto_fe_mul(o->t, e, h);
    fx_crypto_fe_mul(o->z, f, g);
}

FX_CRYPTO_API void fx_crypto_ge_cmov(fx_crypto_ge *o, const fx_crypto_ge *p, uint64_t take) {
    uint64_t m = 0 - take, *d = &o->x[0];
    const uint64_t *s = &p->x[0];
    for (int i = 0; i < 20; i++) d[i] ^= m & (d[i] ^ s[i]);
}

FX_CRYPTO_API void fx_crypto_ge_to_bytes(uint8_t s[32], const fx_crypto_ge *p) {
    fx_crypto_fe zi, x, y;
    uint8_t xs[32];
    fx_crypto_fe_invert(zi, p->z);
    fx_crypto_fe_mul(x, p->x, zi);
    fx_crypto_fe_mul(y, p->y, zi);
    fx_crypto_fe_to_bytes(s, y);
    fx_crypto_fe_to_bytes(xs, x);
    s[31] |= (uint8_t)(xs[0] & 1) << 7;
}

/* The point s encodes; false for bytes that are not one, or not canonical. */
FX_CRYPTO_API bool fx_crypto_ge_from_bytes(fx_crypto_ge *p, const uint8_t s[32]) {
    fx_crypto_fe u, v, v3, x, check, one = {1}, d;
    uint8_t back[32];
    fx_crypto_fe_from_bytes(p->y, s);
    fx_crypto_fe_to_bytes(back, p->y);
    back[31] |= s[31] & 0x80;
    if (memcmp(back, s, 32) != 0) return false; /* y not below p */
    fx_crypto_fe_constant(d, 0);
    fx_crypto_fe_sq(u, p->y);
    fx_crypto_fe_mul(v, u, d);
    fx_crypto_fe_sub(u, u, one);        /* y^2 - 1 */
    fx_crypto_fe_add(v, v, one);        /* d y^2 + 1 */
    fx_crypto_fe_sq(v3, v);
    fx_crypto_fe_mul(v3, v3, v);        /* v^3 */
    fx_crypto_fe_sq(x, v3);
    fx_crypto_fe_mul(x, x, v);
    fx_crypto_fe_mul(x, x, u);          /* u v^7 */
    fx_crypto_fe_pow22523(x, x);
    fx_crypto_fe_mul(x, x, v3);
    fx_crypto_fe_mul(x, x, u);          /* u v^3 (u v^7)^((p-5)/8) */
    fx_crypto_fe_sq(check, x);
    fx_crypto_fe_mul(check, check, v);
    fx_crypto_fe_sub(check, check, u);
    if (!fx_crypto_fe_is_zero(check)) {
        fx_crypto_fe_add(check, check, u);
        fx_crypto_fe_add(check, check, u); /* v x^2 + u */
        if (!fx_crypto_fe_is_zero(check)) return false;
        fx_crypto_fe root;
        fx_crypto_fe_constant(root, 2);
        fx_crypto_fe_mul(x, x, root);
    }
    uint8_t xs[32];
    fx_crypto_fe_to_bytes(xs, x);
    if ((xs[0] & 1) != (s[31] >> 7)) {
        fx_crypto_fe zero = {0};
        if (fx_crypto_fe_is_zero(x)) return false;
        fx_crypto_fe_sub(x, zero, x);
        fx_crypto_fe_carry(x, x[0], x[1], x[2], x[3], x[4]);
    }
    memcpy(p->x, x, sizeof x);
    memset(p->z, 0, sizeof p->z);
    p->z[0] = 1;
    fx_crypto_fe_mul(p->t, p->x, p->y);
    return true;
}

FX_CRYPTO_API void fx_crypto_ge_base(fx_crypto_ge *b) {
    uint8_t s[32];
    memset(s, 0x66, 32);
    s[0] = 0x58;
    fx_crypto_ge_from_bytes(b, s);
}

/* scalar (32 bytes, little endian) times p, four bits at a time, each
 * window's multiple picked from all sixteen so nothing depends on the bits. */
FX_CRYPTO_API void fx_crypto_ge_mul(fx_crypto_ge *o, const uint8_t scalar[32], const fx_crypto_ge *p) {
    fx_crypto_ge table[16], r, pick;
    fx_crypto_ge_identity(&table[0]);
    table[1] = *p;
    for (int i = 2; i < 16; i++) fx_crypto_ge_add(&table[i], &table[i - 1], p);
    fx_crypto_ge_identity(&r);
    for (int i = 63; i >= 0; i--) {
        for (int j = 0; j < 4; j++) fx_crypto_ge_double(&r, &r);
        unsigned w = (scalar[i >> 1] >> ((i & 1) * 4)) & 15;
        fx_crypto_ge_identity(&pick);
        for (unsigned j = 1; j < 16; j++) fx_crypto_ge_cmov(&pick, &table[j], (uint64_t)(j == w));
        fx_crypto_ge_add(&r, &r, &pick);
    }
    *o = r;
}

/* The group's order, L = 2^252 + 27742317777372353535851937790883648493,
 * in 64-bit limbs. */
#define FX_CRYPTO_L0 0x5812631a5cf5d3edULL
#define FX_CRYPTO_L1 0x14def9dea2f79cd6ULL
#define FX_CRYPTO_L3 0x1000000000000000ULL

/* x (n 64-bit limbs, little endian) mod L, a bit at a time, into 32 bytes. */
FX_CRYPTO_API void fx_crypto_sc_reduce(uint8_t out[32], const uint64_t *x, int n) {
    uint64_t r[5] = {0};
    const uint64_t l[5] = {FX_CRYPTO_L0, FX_CRYPTO_L1, 0, FX_CRYPTO_L3, 0};
    for (int i = 64 * n - 1; i >= 0; i--) {
        for (int j = 4; j > 0; j--) r[j] = r[j] << 1 | r[j - 1] >> 63;
        r[0] = r[0] << 1 | ((x[i >> 6] >> (i & 63)) & 1);
        /* r - L, kept where it did not go below zero. */
        uint64_t d[5], borrow = 0;
        for (int j = 0; j < 5; j++) {
            fx_crypto_u128 t = (fx_crypto_u128)r[j] - l[j] - borrow;
            d[j] = (uint64_t)t;
            borrow = (uint64_t)(t >> 64) & 1;
        }
        uint64_t keep = 0 - (borrow ^ 1);
        for (int j = 0; j < 5; j++) r[j] = (d[j] & keep) | (r[j] & ~keep);
    }
    for (int j = 0; j < 4; j++) fx_crypto_store64_le(out + 8 * j, r[j]);
}

FX_CRYPTO_API void fx_crypto_sc_reduce64(uint8_t out[32], const uint8_t h[64]) {
    uint64_t x[8];
    for (int i = 0; i < 8; i++) x[i] = fx_crypto_load64_le(h + 8 * i);
    fx_crypto_sc_reduce(out, x, 8);
}

/* (a * b + c) mod L. */
FX_CRYPTO_API void fx_crypto_sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32], const uint8_t c[32]) {
    uint64_t x[8] = {0}, al[4], bl[4];
    for (int i = 0; i < 4; i++) al[i] = fx_crypto_load64_le(a + 8 * i), bl[i] = fx_crypto_load64_le(b + 8 * i), x[i] = fx_crypto_load64_le(c + 8 * i);
    for (int i = 0; i < 4; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; j++) {
            fx_crypto_u128 t = (fx_crypto_u128)al[i] * bl[j] + x[i + j] + carry;
            x[i + j] = (uint64_t)t;
            carry = (uint64_t)(t >> 64);
        }
        for (int k = i + 4; carry && k < 8; k++) {
            fx_crypto_u128 t = (fx_crypto_u128)x[k] + carry;
            x[k] = (uint64_t)t;
            carry = (uint64_t)(t >> 64);
        }
    }
    fx_crypto_sc_reduce(out, x, 8);
}

/* Is s, little endian, below L? */
FX_CRYPTO_API bool fx_crypto_sc_canonical(const uint8_t s[32]) {
    const uint64_t l[4] = {FX_CRYPTO_L0, FX_CRYPTO_L1, 0, FX_CRYPTO_L3};
    for (int i = 3; i >= 0; i--) {
        uint64_t v = fx_crypto_load64_le(s + 8 * i);
        if (v != l[i]) return v < l[i];
    }
    return false;
}

/* The secret scalar and the nonce's prefix a seed stands for. */
FX_CRYPTO_API void fx_crypto_ed25519_expand(uint8_t scalar[32], uint8_t prefix[32], const uint8_t seed[32]) {
    uint8_t h[64];
    fx_crypto_part part = {seed, 32};
    fx_crypto_sha512_parts(h, &part, 1);
    h[0] &= 248, h[31] &= 127, h[31] |= 64;
    memcpy(scalar, h, 32);
    if (prefix) memcpy(prefix, h + 32, 32);
    fx_crypto_wipe(h, sizeof h);
}

FX_CRYPTO_API void fx_crypto_ed25519_public_key(uint8_t public_key[32], const uint8_t seed[32]) {
    uint8_t a[32];
    fx_crypto_ge b, p;
    fx_crypto_ed25519_expand(a, NULL, seed);
    fx_crypto_ge_base(&b);
    fx_crypto_ge_mul(&p, a, &b);
    fx_crypto_ge_to_bytes(public_key, &p);
    fx_crypto_wipe(a, sizeof a);
}

/* The signature (R, S) of the message given in count parts, as RFC 8032 has
 * it: deterministic, the same bytes for the same seed and message. */
FX_CRYPTO_API void fx_crypto_ed25519_sign(uint8_t signature[64], const fx_crypto_part *parts, size_t count, const uint8_t seed[32]) {
    uint8_t a[32], prefix[32], public_key[32], h[64], r[32], k[32];
    fx_crypto_ge b, p;
    fx_crypto_ed25519_expand(a, prefix, seed);
    fx_crypto_ge_base(&b);
    fx_crypto_ge_mul(&p, a, &b);
    fx_crypto_ge_to_bytes(public_key, &p);

    fx_crypto_sha512_state s;
    fx_crypto_sha512_init(&s);
    fx_crypto_sha512_update(&s, prefix, 32);
    for (size_t i = 0; i < count; i++) fx_crypto_sha512_update(&s, parts[i].bytes, parts[i].len);
    fx_crypto_sha512_final(&s, h);
    fx_crypto_sc_reduce64(r, h);
    fx_crypto_ge_mul(&p, r, &b);
    fx_crypto_ge_to_bytes(signature, &p);

    fx_crypto_sha512_init(&s);
    fx_crypto_sha512_update(&s, signature, 32);
    fx_crypto_sha512_update(&s, public_key, 32);
    for (size_t i = 0; i < count; i++) fx_crypto_sha512_update(&s, parts[i].bytes, parts[i].len);
    fx_crypto_sha512_final(&s, h);
    fx_crypto_sc_reduce64(k, h);
    fx_crypto_sc_muladd(signature + 32, k, a, r);
    fx_crypto_wipe(a, sizeof a), fx_crypto_wipe(prefix, sizeof prefix), fx_crypto_wipe(r, sizeof r);
}

/* Whether signature is public_key's over the message given in count parts. */
FX_CRYPTO_API bool fx_crypto_ed25519_verify(const uint8_t signature[64], const fx_crypto_part *parts, size_t count, const uint8_t public_key[32]) {
    fx_crypto_ge a, b, sb, ka;
    if (!fx_crypto_sc_canonical(signature + 32)) return false;
    if (!fx_crypto_ge_from_bytes(&a, public_key)) return false;
    uint8_t h[64], k[32], check[32];
    fx_crypto_sha512_state s;
    fx_crypto_sha512_init(&s);
    fx_crypto_sha512_update(&s, signature, 32);
    fx_crypto_sha512_update(&s, public_key, 32);
    for (size_t i = 0; i < count; i++) fx_crypto_sha512_update(&s, parts[i].bytes, parts[i].len);
    fx_crypto_sha512_final(&s, h);
    fx_crypto_sc_reduce64(k, h);
    /* [S]B - [k]A, which is R for a good signature. */
    fx_crypto_ge_base(&b);
    fx_crypto_ge_mul(&sb, signature + 32, &b);
    fx_crypto_ge_mul(&ka, k, &a);
    fx_crypto_fe zero = {0};
    fx_crypto_fe_sub(ka.x, zero, ka.x);
    fx_crypto_fe_sub(ka.t, zero, ka.t);
    fx_crypto_ge_add(&sb, &sb, &ka);
    fx_crypto_ge_to_bytes(check, &sb);
    return fx_crypto_equal(check, signature, 32);
}

#endif
