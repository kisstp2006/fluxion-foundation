/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* What a Fluxion C core takes from <string.h> where it is built without a C
 * library - wasm32-freestanding, a browser build, and the static cores that
 * leave the C library to the program they are linked into - each of which
 * that program or the compiler's own runtime supplies. */
#ifndef FX_FREESTANDING_STRING_H
#define FX_FREESTANDING_STRING_H
#include <stddef.h>
void *memcpy(void *to, const void *from, size_t size);
void *memmove(void *to, const void *from, size_t size);
void *memset(void *to, int byte, size_t size);
int memcmp(const void *a, const void *b, size_t size);
size_t strlen(const char *text);
#endif
