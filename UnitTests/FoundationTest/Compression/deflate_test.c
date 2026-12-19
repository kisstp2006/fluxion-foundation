/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Deflate and inflate: streams other encoders wrote, a round trip of every
 * kind of input, and the ways a broken stream is caught. */
#include <stdlib.h>
#include <string.h>

#include "fluxion_deflate.h"
#include "fluxion_test.h"

static fx_inflate_tables tables;
static fx_deflate_state state;

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint64_t next(void) {
    rng ^= rng >> 12, rng ^= rng << 25, rng ^= rng >> 27;
    return rng * 0x2545F4914F6CDD1Dull;
}

static void fill(uint8_t *p, size_t n, int kind) {
    static const char *words[] = {"position", "rotation", "\"name\": ", "true", "0.5", "texture", "{ ", " }", ",\n  ", "return"};
    for (size_t i = 0; i < n;) {
        if (kind == 0) p[i++] = (uint8_t)(next() >> 24);
        else if (kind == 1) p[i] = (uint8_t)(i / 1000), i++;
        else {
            const char *w = words[next() % 10];
            for (size_t k = 0; w[k] && i < n; k++) p[i++] = (uint8_t)w[k];
        }
    }
}

static void round_trip(size_t n, int kind) {
    uint8_t *in = malloc(n + 1), *packed = malloc(fx_deflate_bound(n)), *out = malloc(n + 1);
    fill(in, n, kind);
    size_t m = fx_deflate(&state, in, n, packed, fx_deflate_bound(n)), got = 0;
    FX_CHECK(m > 0 && m <= fx_deflate_bound(n));
    FX_CHECK(fx_inflate(&tables, packed, m, out, n, &got) == FX_INFLATE_OK && got == n && memcmp(in, out, n) == 0);
    if (n) FX_CHECK(fx_inflate(&tables, packed, m, out, n - 1, &got) == FX_INFLATE_FULL);
    if (m > 1) FX_CHECK(fx_inflate(&tables, packed, m / 2, out, n, &got) != FX_INFLATE_OK);
    if (kind == 2 && n > 4096) FX_CHECK(m < n / 3);
    if (kind == 0 && n > 1000) FX_CHECK(m <= n + 10 * (n / 65536 + 1));
    free(in), free(packed), free(out);
}

int main(void) {
    /* zlib's: "hello hello hello hello\n" at level 9 and fixed codes, and a
     * stored block. */
    static const uint8_t fixed[] = {0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0xb9, 0x00};
    uint8_t out[64];
    size_t got = 0;
    FX_CHECK(fx_inflate(&tables, fixed, sizeof fixed, out, sizeof out, &got) == FX_INFLATE_OK);
    FX_CHECK(got == 24 && memcmp(out, "hello hello hello hello\n", 24) == 0);
    static const uint8_t stored[] = {0x01, 0x03, 0x00, 0xfc, 0xff, 'a', 'b', 'c'};
    FX_CHECK(fx_inflate(&tables, stored, sizeof stored, out, sizeof out, &got) == FX_INFLATE_OK && got == 3 && memcmp(out, "abc", 3) == 0);
    static const uint8_t bad_nlen[] = {0x01, 0x03, 0x00, 0xfc, 0xfe, 'a', 'b', 'c'};
    FX_CHECK(fx_inflate(&tables, bad_nlen, sizeof bad_nlen, out, sizeof out, &got) == FX_INFLATE_BROKEN);
    static const uint8_t reserved[] = {0x07, 0x00};
    FX_CHECK(fx_inflate(&tables, reserved, sizeof reserved, out, sizeof out, &got) == FX_INFLATE_BROKEN);
    /* A distance further back than anything written. */
    static const uint8_t too_far[] = {0x4b, 0x04, 0x42, 0x00};
    FX_CHECK(fx_inflate(&tables, too_far, sizeof too_far, out, sizeof out, &got) != FX_INFLATE_OK);

    static const size_t sizes[] = {0, 1, 2, 3, 4, 7, 100, 258, 259, 1000, 4096, 65535, 65536, 65537, 200000};
    for (int kind = 0; kind < 3; kind++)
        for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) round_trip(sizes[i], kind);
    return fx_test_result("fluxion_deflate.h");
}
