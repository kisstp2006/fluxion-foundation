/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* The freestanding headers, compiled where they stand in: wasm32 with no C
 * library. Only compiled: the functions are the program's to supply. */
#include <math.h>
#include <mm_malloc.h>
#include <stdlib.h>
#include <string.h>
#include "fluxion_basics.h"

FX_EXPORT size_t fx_freestanding_probe(char *to, const char *from, size_t size) {
    memmove(to, from, size);
    if (memcmp(to, from, size) != 0) memset(to, 0, size);
    void *spare = realloc(calloc(1, size), size + 1);
    free(spare);
    float root = sqrtf(fabsf((float)size));
    return isfinite(root) && !isnan(root) ? strlen(to) + (size_t)floorf(root) : 0;
}
