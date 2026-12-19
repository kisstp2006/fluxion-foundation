/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef FLUXION_BASICS_H
#define FLUXION_BASICS_H

/* Fluxion Basics: what the Fluxion C cores share instead of each defining it
 * for itself - the platform and the compiler, how a shared library exports
 * its API, and what the optimiser is told about inlining and branches.
 * Macros only: including this costs nothing and links nothing.
 *
 * Every FX_PLATFORM_* and FX_COMPILER_* is defined, as 1 or 0, so it is
 * tested with #if, never #ifdef. Each is exactly one of the compiler's own
 * macros, so trading one for the other changes nothing: Android is Linux too
 * (__linux__), and a compiler that speaks GCC's dialect (__GNUC__) may well
 * be Clang. */

#if defined(_WIN32)
# define FX_PLATFORM_WINDOWS 1
#else
# define FX_PLATFORM_WINDOWS 0
#endif
#if defined(__linux__)
# define FX_PLATFORM_LINUX 1
#else
# define FX_PLATFORM_LINUX 0
#endif
#if defined(__ANDROID__)
# define FX_PLATFORM_ANDROID 1
#else
# define FX_PLATFORM_ANDROID 0
#endif
#if defined(__APPLE__)
# define FX_PLATFORM_APPLE 1
#else
# define FX_PLATFORM_APPLE 0
#endif
#if defined(__wasm__)
# define FX_PLATFORM_WEB 1
#else
# define FX_PLATFORM_WEB 0
#endif

#if defined(_MSC_VER)
# define FX_COMPILER_MSVC 1
#else
# define FX_COMPILER_MSVC 0
#endif
#if defined(__GNUC__)
# define FX_COMPILER_GNU 1
#else
# define FX_COMPILER_GNU 0
#endif
#if defined(__clang__)
# define FX_COMPILER_CLANG 1
#else
# define FX_COMPILER_CLANG 0
#endif

/* A shared library's API: FX_EXPORT where the library is built, FX_IMPORT
 * where it is used. Each library picks between them with its own macro, so
 * that one library's shared build can call another's:
 *
 *     #if !defined(FX_HASH_SHARED)
 *     # define FX_HASH_API
 *     #elif defined(FX_HASH_BUILD)
 *     # define FX_HASH_API FX_EXPORT
 *     #else
 *     # define FX_HASH_API FX_IMPORT
 *     #endif
 */
#if FX_PLATFORM_WINDOWS
# define FX_EXPORT __declspec(dllexport)
# define FX_IMPORT __declspec(dllimport)
#elif FX_COMPILER_GNU
# define FX_EXPORT __attribute__((visibility("default")))
# define FX_IMPORT
#else
# define FX_EXPORT
# define FX_IMPORT
#endif

/* Inlined wherever it is called, a debug build included; plain inline where
 * the compiler has no way to insist. */
#if FX_COMPILER_GNU || FX_COMPILER_CLANG
# define FX_ALWAYS_INLINE inline __attribute__((always_inline))
#elif FX_COMPILER_MSVC
# define FX_ALWAYS_INLINE __forceinline
#else
# define FX_ALWAYS_INLINE inline
#endif

/* Never inlined: the cold path kept out of the hot one. */
#if FX_COMPILER_GNU || FX_COMPILER_CLANG
# define FX_NOINLINE __attribute__((noinline))
#elif FX_COMPILER_MSVC
# define FX_NOINLINE __declspec(noinline)
#else
# define FX_NOINLINE
#endif

/* Which way a branch nearly always goes. */
#if FX_COMPILER_GNU || FX_COMPILER_CLANG
# define FX_LIKELY(x) __builtin_expect(!!(x), 1)
# define FX_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
# define FX_LIKELY(x) (x)
# define FX_UNLIKELY(x) (x)
#endif

/* A function or a variable that some builds do not use. */
#if FX_COMPILER_GNU || FX_COMPILER_CLANG
# define FX_MAYBE_UNUSED __attribute__((unused))
#else
# define FX_MAYBE_UNUSED
#endif

#endif
