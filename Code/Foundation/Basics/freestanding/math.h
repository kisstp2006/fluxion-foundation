/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* What a Fluxion C core takes from <math.h> where it is built without a C
 * library: the functions the compiler's own runtime supplies there, and the
 * classifications the compiler answers itself. */
#ifndef FX_FREESTANDING_MATH_H
#define FX_FREESTANDING_MATH_H
float fabsf(float x);
float fmaxf(float a, float b);
float fminf(float a, float b);
float fmodf(float a, float b);
float roundf(float x);
float floorf(float x);
float ceilf(float x);
float truncf(float x);
float sqrtf(float x);
#define isfinite(x) __builtin_isfinite(x)
#define isnan(x) __builtin_isnan(x)
#define isinf(x) __builtin_isinf(x)
#define signbit(x) __builtin_signbit(x)
#define NAN __builtin_nanf("")
#define INFINITY __builtin_inff()
#endif
