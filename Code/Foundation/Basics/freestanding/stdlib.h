/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* What a Fluxion C core takes from <stdlib.h> where it is built without a C
 * library: the heap, which the program it is linked into supplies there (a
 * browser build's from the page's memory). */
#ifndef FX_FREESTANDING_STDLIB_H
#define FX_FREESTANDING_STDLIB_H
#include <stddef.h>
void *malloc(size_t size);
void *calloc(size_t count, size_t size);
void *realloc(void *pointer, size_t size);
void free(void *pointer);
#endif
