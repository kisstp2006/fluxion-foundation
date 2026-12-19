/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* <xmmintrin.h> brings in _mm_malloc and _mm_free, and with them <stdlib.h>.
 * A core that allocates nothing but uses SSE, built without a C library, gets
 * this in place of the compiler's own, and so no heap it never asked for. */
#ifndef FX_FREESTANDING_MM_MALLOC_H
#define FX_FREESTANDING_MM_MALLOC_H
#endif
