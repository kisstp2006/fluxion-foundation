/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef FLUXION_DEFLATE_H
#define FLUXION_DEFLATE_H

/* Fluxion Deflate: raw deflate (RFC 1951) both ways, for whole buffers.
 *
 *   fx_inflate   the compressed bytes in, the plain ones out, into a buffer
 *                the caller sized; codes of up to 11 bits (lengths) and 8
 *                bits (distances) are looked up in one step, the rest in two,
 *                and a refill reads eight bytes at once
 *   fx_deflate   lazy matching on hash chains keyed on four bytes, about as
 *                small as zlib's default level and faster, and each block
 *                written dynamic, fixed or stored, whichever is smallest;
 *                the input is taken 64 KiB at a time, each piece matched
 *                only within itself
 *
 * Every function is defined here, static inline. Neither allocates: the
 * tables live in a struct the caller provides, so one can be kept and used
 * again. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fluxion_basics.h"

#define FX_DEFLATE_API static inline FX_MAYBE_UNUSED

typedef enum fx_inflate_status {
    FX_INFLATE_OK = 0,
    /* Not a deflate stream, or one that ends before its last block does. */
    FX_INFLATE_BROKEN = 1,
    /* There is more output than the buffer holds. */
    FX_INFLATE_FULL = 2,
} fx_inflate_status;

/* ------------------------------------------------------------- inflate */

enum {
    FX_INFLATE_LITLEN_BITS = 11,
    FX_INFLATE_DIST_BITS = 8,
    /* Each long code's prefix gets a table of 2^(longest - root) entries;
     * these bound the most any valid code can ask for. */
    FX_INFLATE_LITLEN_SIZE = (1 << FX_INFLATE_LITLEN_BITS) + 288 * 16,
    FX_INFLATE_DIST_SIZE = (1 << FX_INFLATE_DIST_BITS) + 32 * 128,
};

/* An entry: bits 0-4 how many bits the code takes, 5-7 its kind, 8-11 how
 * many extra bits follow (or a subtable's index bits), 16-31 the value (a
 * literal, a base, or where a subtable starts). */
enum { FX_INFLATE_LITERAL = 0, FX_INFLATE_BASE = 1, FX_INFLATE_END = 2, FX_INFLATE_SUB = 3, FX_INFLATE_INVALID = 4 };
#define FX_INFLATE_ENTRY(kind, extra, value) ((uint32_t)(value) << 16 | (uint32_t)(extra) << 8 | (uint32_t)(kind) << 5)

typedef struct fx_inflate_tables {
    uint32_t litlen[FX_INFLATE_LITLEN_SIZE];
    uint32_t dist[FX_INFLATE_DIST_SIZE];
} fx_inflate_tables;

FX_DEFLATE_API const uint16_t *fx_deflate_length_base(void) {
    static const uint16_t base[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    return base;
}
FX_DEFLATE_API const uint8_t *fx_deflate_length_extra(void) {
    static const uint8_t extra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    return extra;
}
FX_DEFLATE_API const uint16_t *fx_deflate_dist_base(void) {
    static const uint16_t base[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    return base;
}
FX_DEFLATE_API const uint8_t *fx_deflate_dist_extra(void) {
    static const uint8_t extra[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    return extra;
}

FX_DEFLATE_API unsigned fx_deflate_reverse(unsigned code, int len) {
    unsigned r = 0;
    for (int b = 0; b < len; b++) r = r << 1 | ((code >> b) & 1);
    return r;
}

/* What symbol s of a code of the given kind stands for, before its length is
 * added in. kind 0 literal/length, 1 distance, 2 code length. */
FX_DEFLATE_API uint32_t fx_inflate_meaning(int kind, int s) {
    if (kind == 2) return FX_INFLATE_ENTRY(FX_INFLATE_LITERAL, 0, s);
    if (kind == 1) return s < 30 ? FX_INFLATE_ENTRY(FX_INFLATE_BASE, fx_deflate_dist_extra()[s], fx_deflate_dist_base()[s]) : FX_INFLATE_ENTRY(FX_INFLATE_INVALID, 0, 0);
    if (s < 256) return FX_INFLATE_ENTRY(FX_INFLATE_LITERAL, 0, s);
    if (s == 256) return FX_INFLATE_ENTRY(FX_INFLATE_END, 0, 0);
    if (s < 286) return FX_INFLATE_ENTRY(FX_INFLATE_BASE, fx_deflate_length_extra()[s - 257], fx_deflate_length_base()[s - 257]);
    return FX_INFLATE_ENTRY(FX_INFLATE_INVALID, 0, 0);
}

/* The lookup table of a canonical code, from its lengths. False when the
 * lengths over-subscribe the code space; an incomplete code is kept, and a
 * stream that uses a missing code is caught where it does. */
FX_DEFLATE_API bool fx_inflate_build(uint32_t *table, size_t capacity, int root, const uint8_t *lens, int n, int kind) {
    uint16_t count[16] = {0}, next[16];
    uint8_t sub[1 << FX_INFLATE_LITLEN_BITS];
    for (int s = 0; s < n; s++) count[lens[s]]++;
    count[0] = 0;
    int left = 1;
    for (int len = 1; len < 16; len++) {
        left = left * 2 - count[len];
        if (left < 0) return false;
    }
    unsigned code = 0;
    for (int len = 1; len < 16; len++) next[len] = (uint16_t)(code = (code + count[len - 1]) << 1);
    const uint32_t invalid = FX_INFLATE_ENTRY(FX_INFLATE_INVALID, 0, 0), mask = (1u << root) - 1;
    for (unsigned i = 0; i <= mask; i++) table[i] = invalid, sub[i] = 0;

    uint16_t walk[16];
    memcpy(walk, next, sizeof walk);
    for (int s = 0; s < n; s++) {
        int len = lens[s];
        if (len <= root) continue;
        unsigned p = fx_deflate_reverse(walk[len]++, len) & mask;
        if (len - root > sub[p]) sub[p] = (uint8_t)(len - root);
    }
    size_t at = mask + 1;
    for (unsigned p = 0; p <= mask; p++) {
        if (!sub[p]) continue;
        if (at + ((size_t)1 << sub[p]) > capacity) return false;
        table[p] = FX_INFLATE_ENTRY(FX_INFLATE_SUB, sub[p], at) | (uint32_t)root;
        for (size_t i = 0; i < (size_t)1 << sub[p]; i++) table[at + i] = invalid;
        at += (size_t)1 << sub[p];
    }
    for (int s = 0; s < n; s++) {
        int len = lens[s];
        if (!len) continue;
        unsigned rev = fx_deflate_reverse(next[len]++, len);
        uint32_t meaning = fx_inflate_meaning(kind, s);
        if (len <= root) {
            for (unsigned i = rev; i <= mask; i += 1u << len) table[i] = meaning | (uint32_t)len;
        } else {
            uint32_t e = table[rev & mask];
            size_t start = e >> 16;
            unsigned size = 1u << ((e >> 8) & 15);
            for (unsigned i = rev >> root; i < size; i += 1u << (len - root)) table[start + i] = meaning | (uint32_t)(len - root);
        }
    }
    return true;
}

typedef struct fx_inflate_bits {
    const uint8_t *in, *end;
    uint64_t bits;
    unsigned count;
    size_t over; /* zero bytes made up past the end */
} fx_inflate_bits;

/* At least 56 bits in hand: eight bytes at once while there are eight. */
static FX_ALWAYS_INLINE void fx_inflate_refill(fx_inflate_bits *b) {
    if (FX_LIKELY(b->end - b->in >= 8)) {
        uint64_t word;
        memcpy(&word, b->in, 8); /* every target is little-endian */
        b->bits |= word << b->count;
        b->in += (63 - b->count) >> 3;
        b->count |= 56;
        return;
    }
    while (b->count <= 56) {
        if (b->in < b->end) b->bits |= (uint64_t)*b->in++ << b->count;
        else b->over++;
        b->count += 8;
    }
}

static FX_ALWAYS_INLINE uint32_t fx_inflate_take(fx_inflate_bits *b, unsigned n) {
    uint32_t v = (uint32_t)(b->bits & ((1ull << n) - 1));
    b->bits >>= n, b->count -= n;
    return v;
}

/* The next entry of table; the caller has refilled. */
static FX_ALWAYS_INLINE uint32_t fx_inflate_decode(fx_inflate_bits *b, const uint32_t *table, unsigned root) {
    uint32_t e = table[b->bits & ((1u << root) - 1)];
    if (FX_UNLIKELY(((e >> 5) & 7) == FX_INFLATE_SUB)) {
        b->bits >>= root, b->count -= root;
        e = table[(e >> 16) + (b->bits & ((1u << ((e >> 8) & 15)) - 1))];
    }
    b->bits >>= e & 31, b->count -= e & 31;
    return e;
}

FX_DEFLATE_API bool fx_inflate_overrun(const fx_inflate_bits *b) { return b->over * 8 > b->count; }

/* The lengths of a dynamic block's two codes, from its header. */
FX_DEFLATE_API bool fx_inflate_header(fx_inflate_bits *b, fx_inflate_tables *t) {
    static const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    fx_inflate_refill(b);
    unsigned hlit = fx_inflate_take(b, 5) + 257, hdist = fx_inflate_take(b, 5) + 1, hclen = fx_inflate_take(b, 4) + 4;
    if (hlit > 286 || hdist > 30) return false;
    uint8_t cl[19] = {0}, lens[286 + 30];
    for (unsigned i = 0; i < hclen; i++) {
        fx_inflate_refill(b);
        cl[order[i]] = (uint8_t)fx_inflate_take(b, 3);
    }
    uint32_t cl_table[1 << 7];
    if (!fx_inflate_build(cl_table, 1 << 7, 7, cl, 19, 2)) return false;
    for (unsigned i = 0; i < hlit + hdist;) {
        fx_inflate_refill(b);
        uint32_t e = fx_inflate_decode(b, cl_table, 7);
        if (((e >> 5) & 7) != FX_INFLATE_LITERAL) return false;
        unsigned sym = e >> 16, repeat, value = 0;
        if (sym < 16) {
            lens[i++] = (uint8_t)sym;
            continue;
        }
        if (sym == 16) {
            if (!i) return false;
            value = lens[i - 1], repeat = 3 + fx_inflate_take(b, 2);
        } else if (sym == 17) {
            repeat = 3 + fx_inflate_take(b, 3);
        } else {
            repeat = 11 + fx_inflate_take(b, 7);
        }
        if (i + repeat > hlit + hdist) return false;
        memset(lens + i, (int)value, repeat);
        i += repeat;
    }
    if (!lens[256]) return false;
    return fx_inflate_build(t->litlen, FX_INFLATE_LITLEN_SIZE, FX_INFLATE_LITLEN_BITS, lens, (int)hlit, 0) &&
           fx_inflate_build(t->dist, FX_INFLATE_DIST_SIZE, FX_INFLATE_DIST_BITS, lens + hlit, (int)hdist, 1);
}

/* One raw deflate stream from in[0..in_len) into out[0..capacity), its
 * length in *written. FX_INFLATE_FULL when it holds more than capacity. */
FX_DEFLATE_API fx_inflate_status fx_inflate(fx_inflate_tables *t, const uint8_t *in, size_t in_len, uint8_t *out, size_t capacity, size_t *written) {
    fx_inflate_bits b = {in, in + in_len, 0, 0, 0};
    uint8_t *o = out, *const o_end = out + capacity;
    bool last;
    *written = 0;
    do {
        fx_inflate_refill(&b);
        last = fx_inflate_take(&b, 1);
        unsigned type = fx_inflate_take(&b, 2);
        if (type == 0) {
            /* Stored: back to the byte boundary, and the bytes as they are. */
            fx_inflate_take(&b, b.count & 7);
            size_t held = b.count / 8;
            if (held < b.over) return FX_INFLATE_BROKEN;
            b.in -= held - b.over;
            b.bits = 0, b.count = 0, b.over = 0;
            if (b.end - b.in < 4) return FX_INFLATE_BROKEN;
            unsigned len = b.in[0] | b.in[1] << 8, nlen = b.in[2] | b.in[3] << 8;
            b.in += 4;
            if ((len ^ 0xffff) != nlen || (size_t)(b.end - b.in) < len) return FX_INFLATE_BROKEN;
            if ((size_t)(o_end - o) < len) return FX_INFLATE_FULL;
            memcpy(o, b.in, len);
            o += len, b.in += len;
            continue;
        }
        if (type == 1) {
            uint8_t lens[288 + 32];
            memset(lens, 8, 144);
            memset(lens + 144, 9, 112);
            memset(lens + 256, 7, 24);
            memset(lens + 280, 8, 8);
            memset(lens + 288, 5, 32);
            fx_inflate_build(t->litlen, FX_INFLATE_LITLEN_SIZE, FX_INFLATE_LITLEN_BITS, lens, 288, 0);
            fx_inflate_build(t->dist, FX_INFLATE_DIST_SIZE, FX_INFLATE_DIST_BITS, lens + 288, 32, 1);
        } else if (type != 2 || !fx_inflate_header(&b, t)) {
            return FX_INFLATE_BROKEN;
        }
        for (;;) {
            /* 56 bits cover a length's code and extra bits and a distance's
             * code and extra bits: 15 + 5 + 15 + 13. */
            fx_inflate_refill(&b);
            uint32_t e = fx_inflate_decode(&b, t->litlen, FX_INFLATE_LITLEN_BITS);
            unsigned kind = (e >> 5) & 7;
            if (FX_LIKELY(kind == FX_INFLATE_LITERAL)) {
                if (FX_UNLIKELY(o == o_end)) return FX_INFLATE_FULL;
                *o++ = (uint8_t)(e >> 16);
                continue;
            }
            if (kind == FX_INFLATE_END) break;
            if (kind != FX_INFLATE_BASE) return FX_INFLATE_BROKEN;
            size_t len = (e >> 16) + fx_inflate_take(&b, (e >> 8) & 15);
            uint32_t d = fx_inflate_decode(&b, t->dist, FX_INFLATE_DIST_BITS);
            if (((d >> 5) & 7) != FX_INFLATE_BASE) return FX_INFLATE_BROKEN;
            size_t dist = (d >> 16) + fx_inflate_take(&b, (d >> 8) & 15);
            if (FX_UNLIKELY(dist > (size_t)(o - out) || fx_inflate_overrun(&b))) return FX_INFLATE_BROKEN;
            const uint8_t *from = o - dist;
            if (FX_LIKELY((size_t)(o_end - o) >= len + 8)) {
                uint8_t *stop = o + len;
                if (dist >= 8) {
                    do {
                        memcpy(o, from, 8);
                        o += 8, from += 8;
                    } while (o < stop);
                } else if (dist == 1) {
                    memset(o, *from, len);
                } else {
                    while (o < stop) *o++ = *from++;
                }
                o = stop;
            } else {
                if ((size_t)(o_end - o) < len) return FX_INFLATE_FULL;
                while (len--) *o++ = *from++;
            }
        }
        if (fx_inflate_overrun(&b)) return FX_INFLATE_BROKEN;
    } while (!last);
    *written = (size_t)(o - out);
    return FX_INFLATE_OK;
}

/* ------------------------------------------------------------- deflate */

enum {
    FX_DEFLATE_PIECE = 1 << 16,
    FX_DEFLATE_HASH_BITS = 15,
    FX_DEFLATE_WINDOW = 1 << 15,
    FX_DEFLATE_MIN_MATCH = 3,
    FX_DEFLATE_MAX_MATCH = 258,
};

typedef struct fx_deflate_code {
    uint16_t code[288]; /* bit-reversed, ready to write */
    uint8_t len[288];
} fx_deflate_code;

/* What one compression needs besides its input and output: the hash chains
 * and the matches found. About 450 KiB, and kept between calls. */
typedef struct fx_deflate_state {
    uint16_t head[1 << FX_DEFLATE_HASH_BITS];
    uint16_t prev[FX_DEFLATE_PIECE];
    uint16_t litlen[FX_DEFLATE_PIECE]; /* a literal, or a match's length */
    uint16_t dist[FX_DEFLATE_PIECE];   /* zero for a literal */
    uint32_t freq_litlen[288], freq_dist[32];
    size_t count;
} fx_deflate_state;

/* The most fx_deflate can write for len bytes. */
FX_DEFLATE_API size_t fx_deflate_bound(size_t len) { return len + 10 * (len / FX_DEFLATE_PIECE + 1) + 16; }

FX_DEFLATE_API unsigned fx_deflate_length_code(unsigned len) {
    static uint8_t code[FX_DEFLATE_MAX_MATCH + 1];
    static volatile bool ready;
    if (FX_UNLIKELY(!ready)) {
        const uint16_t *base = fx_deflate_length_base();
        for (unsigned l = 3, c = 0; l <= FX_DEFLATE_MAX_MATCH; l++) {
            while (c < 28 && base[c + 1] <= l) c++;
            code[l] = (uint8_t)c;
        }
        ready = true;
    }
    return code[len];
}

FX_DEFLATE_API unsigned fx_deflate_dist_code(unsigned dist) {
    if (dist <= 4) return dist - 1;
    unsigned top = 31 - (unsigned)__builtin_clz(dist - 1);
    return 2 * top + (((dist - 1) >> (top - 1)) & 1);
}

/* Code lengths of at most limit bits for n symbols of these frequencies:
 * minimum redundancy computed in place (Moffat and Katajainen), and the
 * longest pushed back under limit by moving leaves up, as the counts allow. */
FX_DEFLATE_API void fx_deflate_lengths(const uint32_t *freq, int n, int limit, uint8_t *lens) {
    int sym[288], a[288], used = 0;
    memset(lens, 0, (size_t)n);
    for (int s = 0; s < n; s++) {
        if (!freq[s]) continue;
        int i = used++;
        while (i > 0 && freq[sym[i - 1]] > freq[s]) sym[i] = sym[i - 1], i--;
        sym[i] = s;
    }
    if (used == 0) return;
    if (used == 1) {
        lens[sym[0]] = 1;
        return;
    }
    for (int i = 0; i < used; i++) a[i] = (int)freq[sym[i]];
    a[0] += a[1];
    int root = 0, leaf = 2, next;
    for (next = 1; next < used - 1; next++) {
        if (leaf >= used || a[root] < a[leaf]) a[next] = a[root], a[root++] = next;
        else a[next] = a[leaf++];
        if (leaf >= used || (root < next && a[root] < a[leaf])) a[next] += a[root], a[root++] = next;
        else a[next] += a[leaf++];
    }
    a[used - 2] = 0;
    for (next = used - 3; next >= 0; next--) a[next] = a[a[next]] + 1;
    int avail = 1, taken = 0, depth = 0;
    root = used - 2, next = used - 1;
    while (avail > 0) {
        while (root >= 0 && a[root] == depth) taken++, root--;
        while (avail > taken) a[next--] = depth, avail--;
        avail = 2 * taken, depth++, taken = 0;
    }
    int per[33] = {0};
    for (int i = 0; i < used; i++) per[a[i] > 32 ? 32 : a[i]]++;
    for (int i = limit + 1; i <= 32; i++) per[limit] += per[i], per[i] = 0;
    uint32_t total = 0;
    for (int i = limit; i > 0; i--) total += (uint32_t)per[i] << (limit - i);
    while (total != 1u << limit) {
        per[limit]--;
        for (int i = limit - 1; i > 0; i--)
            if (per[i]) {
                per[i]--, per[i + 1] += 2;
                break;
            }
        total--;
    }
    /* The rarest symbols get the longest codes. */
    int i = 0;
    for (int len = limit; len > 0; len--)
        for (int k = per[len]; k > 0; k--) lens[sym[i++]] = (uint8_t)len;
}

FX_DEFLATE_API void fx_deflate_codes(fx_deflate_code *c, const uint8_t *lens, int n) {
    uint16_t count[16] = {0}, next[16];
    for (int s = 0; s < n; s++) count[lens[s]]++;
    count[0] = 0;
    unsigned code = 0;
    for (int len = 1; len < 16; len++) next[len] = (uint16_t)(code = (code + count[len - 1]) << 1);
    for (int s = 0; s < n; s++) {
        c->len[s] = lens[s];
        c->code[s] = lens[s] ? (uint16_t)fx_deflate_reverse(next[lens[s]]++, lens[s]) : 0;
    }
}

typedef struct fx_deflate_writer {
    uint8_t *out;
    uint64_t bits;
    unsigned count;
} fx_deflate_writer;

static FX_ALWAYS_INLINE void fx_deflate_put(fx_deflate_writer *w, uint32_t bits, unsigned n) {
    w->bits |= (uint64_t)bits << w->count;
    w->count += n;
    if (w->count >= 32) {
        uint32_t low = (uint32_t)w->bits;
        memcpy(w->out, &low, 4);
        w->out += 4, w->bits >>= 32, w->count -= 32;
    }
}

FX_DEFLATE_API void fx_deflate_flush(fx_deflate_writer *w) {
    while (w->count > 0) {
        *w->out++ = (uint8_t)w->bits;
        w->bits >>= 8;
        w->count = w->count > 8 ? w->count - 8 : 0;
    }
}

static inline uint32_t fx_deflate_load32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

/* Hash chains over one piece, keyed on four bytes, lazy matching: a match is
 * taken only if the one starting a byte later is no longer. */
FX_DEFLATE_API void fx_deflate_match(fx_deflate_state *s, const uint8_t *in, size_t n) {
    enum { GOOD = 4, LAZY = 8, NICE = 128, CHAIN = 96 };
    unsigned bits = 8;
    while (bits < FX_DEFLATE_HASH_BITS && ((size_t)1 << bits) < n) bits++;
    memset(s->head, 0xff, sizeof(uint16_t) << bits);
    memset(s->freq_litlen, 0, sizeof s->freq_litlen);
    memset(s->freq_dist, 0, sizeof s->freq_dist);
    s->count = 0;
#define FX_DEFLATE_HASH(p) ((fx_deflate_load32(in + (p)) * 0x9E3779B1u) >> (32 - bits))
#define FX_DEFLATE_INSERT(p) (s->prev[p] = s->head[h = FX_DEFLATE_HASH(p)], s->head[h] = (uint16_t)(p))
#define FX_DEFLATE_LITERAL(p) (s->litlen[s->count] = in[p], s->dist[s->count++] = 0, s->freq_litlen[in[p]]++)
    size_t prev_len = 0, prev_dist = 0, pos = 0;
    bool waiting = false;
    uint32_t h;
    while (pos < n) {
        size_t best = 0, best_dist = 0;
        if (pos + 4 <= n) {
            FX_DEFLATE_INSERT(pos);
            size_t limit = n - pos < FX_DEFLATE_MAX_MATCH ? n - pos : FX_DEFLATE_MAX_MATCH;
            if (prev_len < LAZY && prev_len < limit) {
                unsigned chain = prev_len >= GOOD ? CHAIN / 4 : CHAIN;
                best = prev_len > 2 ? prev_len : 2;
                for (unsigned c = s->prev[pos]; c != 0xffff && pos - c <= FX_DEFLATE_WINDOW && chain--; c = s->prev[c]) {
                    const uint8_t *a = in + c, *b = in + pos;
                    /* The byte that would make it longer, then the first four. */
                    if (a[best] != b[best] || fx_deflate_load32(a) != fx_deflate_load32(b)) continue;
                    size_t len = 4;
                    while (len + 8 <= limit) {
                        uint64_t x, y;
                        memcpy(&x, a + len, 8), memcpy(&y, b + len, 8);
                        if (x != y) {
                            len += (size_t)__builtin_ctzll(x ^ y) >> 3;
                            goto measured;
                        }
                        len += 8;
                    }
                    while (len < limit && a[len] == b[len]) len++;
                measured:
                    if (len > limit) len = limit;
                    if (len > best) {
                        best = len, best_dist = pos - c;
                        if (len >= NICE || len == limit) break;
                    }
                }
                if (best_dist == 0) best = 0;
            } else {
                best = 0;
            }
        }
        if (prev_len >= FX_DEFLATE_MIN_MATCH && best <= prev_len) {
            /* The match that started a byte back wins: take it. */
            s->litlen[s->count] = (uint16_t)prev_len, s->dist[s->count++] = (uint16_t)prev_dist;
            s->freq_litlen[257 + fx_deflate_length_code((unsigned)prev_len)]++;
            s->freq_dist[fx_deflate_dist_code((unsigned)prev_dist)]++;
            size_t stop = pos - 1 + prev_len;
            for (pos++; pos < stop; pos++)
                if (pos + 4 <= n) FX_DEFLATE_INSERT(pos);
            prev_len = 0, waiting = false;
            continue;
        }
        if (waiting) FX_DEFLATE_LITERAL(pos - 1);
        waiting = true, prev_len = best, prev_dist = best_dist;
        pos++;
    }
    if (waiting) FX_DEFLATE_LITERAL(n - 1);
#undef FX_DEFLATE_HASH
#undef FX_DEFLATE_INSERT
#undef FX_DEFLATE_LITERAL
}

/* How many bits the matches take written with these codes. */
FX_DEFLATE_API size_t fx_deflate_cost(const fx_deflate_state *s, const uint8_t *lit_lens, const uint8_t *dist_lens) {
    size_t bits = 0;
    for (int i = 0; i < 286; i++) bits += (size_t)s->freq_litlen[i] * lit_lens[i];
    for (int i = 0; i < 30; i++) bits += (size_t)s->freq_dist[i] * (dist_lens[i] + fx_deflate_dist_extra()[i]);
    for (int i = 0; i < 29; i++) bits += (size_t)s->freq_litlen[257 + i] * fx_deflate_length_extra()[i];
    return bits;
}

FX_DEFLATE_API void fx_deflate_symbols(fx_deflate_writer *w, const fx_deflate_state *s, const fx_deflate_code *lit, const fx_deflate_code *dist) {
    for (size_t i = 0; i < s->count; i++) {
        unsigned v = s->litlen[i], d = s->dist[i];
        if (!d) {
            fx_deflate_put(w, lit->code[v], lit->len[v]);
            continue;
        }
        unsigned lc = fx_deflate_length_code(v), dc = fx_deflate_dist_code(d);
        fx_deflate_put(w, lit->code[257 + lc] | (uint32_t)(v - fx_deflate_length_base()[lc]) << lit->len[257 + lc], lit->len[257 + lc] + fx_deflate_length_extra()[lc]);
        fx_deflate_put(w, dist->code[dc] | (uint32_t)(d - fx_deflate_dist_base()[dc]) << dist->len[dc], dist->len[dc] + fx_deflate_dist_extra()[dc]);
    }
    fx_deflate_put(w, lit->code[256], lit->len[256]);
}

/* One piece as one block, whichever kind is smallest. */
FX_DEFLATE_API void fx_deflate_piece(fx_deflate_state *s, fx_deflate_writer *w, const uint8_t *in, size_t n, bool last) {
    static const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    fx_deflate_match(s, in, n);
    s->freq_litlen[256] = 1;
    uint8_t lens[288 + 32], fixed[288 + 32];
    fx_deflate_lengths(s->freq_litlen, 286, 15, lens);
    fx_deflate_lengths(s->freq_dist, 30, 15, lens + 288);
    int hlit = 286, hdist = 30;
    while (hlit > 257 && !lens[hlit - 1]) hlit--;
    while (hdist > 1 && !lens[288 + hdist - 1]) hdist--;
    if (!lens[288]) {
        bool any = false;
        for (int i = 0; i < 30; i++) any |= lens[288 + i] != 0;
        if (!any) lens[288] = 1; /* a block with no distance still says one */
    }

    /* The code lengths, run-length coded. */
    uint8_t all[286 + 30], runs[286 + 30], extra[286 + 30];
    int total = 0, nruns = 0;
    memcpy(all, lens, (size_t)hlit);
    memcpy(all + hlit, lens + 288, (size_t)hdist);
    total = hlit + hdist;
    uint32_t cl_freq[19] = {0};
    for (int i = 0; i < total;) {
        int v = all[i], r = 1;
        while (i + r < total && all[i + r] == v) r++;
        if (v == 0 && r >= 3) {
            int k = r > 138 ? 138 : r;
            runs[nruns] = k >= 11 ? 18 : 17, extra[nruns++] = (uint8_t)(k >= 11 ? k - 11 : k - 3);
            i += k;
        } else if (v != 0 && r >= 4) {
            runs[nruns] = (uint8_t)v, extra[nruns++] = 0;
            int k = r - 1 > 6 ? 6 : r - 1;
            runs[nruns] = 16, extra[nruns++] = (uint8_t)(k - 3);
            i += 1 + k;
        } else {
            runs[nruns] = (uint8_t)v, extra[nruns++] = 0;
            i++;
        }
    }
    for (int i = 0; i < nruns; i++) cl_freq[runs[i]]++;
    uint8_t cl_lens[19];
    fx_deflate_lengths(cl_freq, 19, 7, cl_lens);
    int hclen = 19;
    while (hclen > 4 && !cl_lens[order[hclen - 1]]) hclen--;

    size_t dynamic = 3 + 14 + 3 * (size_t)hclen;
    for (int i = 0; i < nruns; i++) dynamic += cl_lens[runs[i]] + (runs[i] == 16 ? 2 : runs[i] == 17 ? 3 : runs[i] == 18 ? 7 : 0);
    dynamic += fx_deflate_cost(s, lens, lens + 288);
    memset(fixed, 8, 144), memset(fixed + 144, 9, 112), memset(fixed + 256, 7, 24), memset(fixed + 280, 8, 8), memset(fixed + 288, 5, 32);
    size_t fixed_cost = 3 + fx_deflate_cost(s, fixed, fixed + 288);
    size_t stored = (n / 65535 + 1) * 40 + 8 * n + 7;

    fx_deflate_code lit, dist;
    if (stored <= dynamic && stored <= fixed_cost) {
        size_t at = 0;
        do {
            size_t k = n - at > 65535 ? 65535 : n - at;
            fx_deflate_put(w, (last && at + k == n) ? 1 : 0, 3);
            fx_deflate_flush(w);
            w->bits = 0, w->count = 0;
            w->out[0] = (uint8_t)k, w->out[1] = (uint8_t)(k >> 8), w->out[2] = (uint8_t)~k, w->out[3] = (uint8_t)(~k >> 8);
            memcpy(w->out + 4, in + at, k);
            w->out += 4 + k, at += k;
        } while (at < n);
        return;
    }
    if (fixed_cost <= dynamic) {
        fx_deflate_put(w, last | 1u << 1, 3);
        fx_deflate_codes(&lit, fixed, 288);
        fx_deflate_codes(&dist, fixed + 288, 30);
    } else {
        fx_deflate_put(w, last | 2u << 1, 3);
        fx_deflate_put(w, (uint32_t)(hlit - 257) | (uint32_t)(hdist - 1) << 5 | (uint32_t)(hclen - 4) << 10, 14);
        for (int i = 0; i < hclen; i++) fx_deflate_put(w, cl_lens[order[i]], 3);
        fx_deflate_code cl;
        fx_deflate_codes(&cl, cl_lens, 19);
        for (int i = 0; i < nruns; i++) {
            unsigned r = runs[i];
            fx_deflate_put(w, cl.code[r], cl.len[r]);
            if (r >= 16) fx_deflate_put(w, extra[i], r == 16 ? 2 : r == 17 ? 3 : 7);
        }
        fx_deflate_codes(&lit, lens, 286);
        fx_deflate_codes(&dist, lens + 288, 30);
    }
    fx_deflate_symbols(w, s, &lit, &dist);
}

/* Compress in[0..len) into out, which holds at least fx_deflate_bound(len)
 * bytes; the length written, or 0 when out is too small. */
FX_DEFLATE_API size_t fx_deflate(fx_deflate_state *s, const uint8_t *in, size_t len, uint8_t *out, size_t capacity) {
    if (capacity < fx_deflate_bound(len)) return 0;
    fx_deflate_writer w = {out, 0, 0};
    size_t at = 0;
    do {
        size_t n = len - at > FX_DEFLATE_PIECE ? FX_DEFLATE_PIECE : len - at;
        fx_deflate_piece(s, &w, in + at, n, at + n == len);
        at += n;
    } while (at < len);
    fx_deflate_flush(&w);
    return (size_t)(w.out - out);
}

#endif
