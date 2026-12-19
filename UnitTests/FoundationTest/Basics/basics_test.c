/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* fluxion_basics.h against what the compiler itself says, and the harness
 * the other cores' tests use. */
#include <string.h>
#include "fluxion_basics.h"
#include "fluxion_test.h"

#define TEXT_(x) #x
#define TEXT(x) TEXT_(x)

/* Each macro and the compiler's own, as 1 or 0. */
#define SAME(fx, own) FX_CHECK((fx) == (own))
#if defined(_WIN32)
# define OWN_WINDOWS 1
#else
# define OWN_WINDOWS 0
#endif
#if defined(__linux__)
# define OWN_LINUX 1
#else
# define OWN_LINUX 0
#endif
#if defined(__ANDROID__)
# define OWN_ANDROID 1
#else
# define OWN_ANDROID 0
#endif
#if defined(__APPLE__)
# define OWN_APPLE 1
#else
# define OWN_APPLE 0
#endif
#if defined(__wasm__)
# define OWN_WEB 1
#else
# define OWN_WEB 0
#endif
#if defined(_MSC_VER)
# define OWN_MSVC 1
#else
# define OWN_MSVC 0
#endif
#if defined(__GNUC__)
# define OWN_GNU 1
#else
# define OWN_GNU 0
#endif
#if defined(__clang__)
# define OWN_CLANG 1
#else
# define OWN_CLANG 0
#endif

/* The export pattern, as a library would write it, built and used shared. */
#define FX_DEMO_SHARED
#define FX_DEMO_BUILD
#if !defined(FX_DEMO_SHARED)
# define FX_DEMO_API
#elif defined(FX_DEMO_BUILD)
# define FX_DEMO_API FX_EXPORT
#else
# define FX_DEMO_API FX_IMPORT
#endif

FX_DEMO_API int fx_demo_twice(int x);
FX_DEMO_API int fx_demo_twice(int x) { return 2 * x; }
static FX_ALWAYS_INLINE int thrice(int x) { return 3 * x; }
static FX_NOINLINE int cold(int x) { return FX_UNLIKELY(x < 0) ? -x : x; }
FX_MAYBE_UNUSED static int never_called(void) { return 0; }

int main(void) {
    SAME(FX_PLATFORM_WINDOWS, OWN_WINDOWS);
    SAME(FX_PLATFORM_LINUX, OWN_LINUX);
    SAME(FX_PLATFORM_ANDROID, OWN_ANDROID);
    SAME(FX_PLATFORM_APPLE, OWN_APPLE);
    SAME(FX_PLATFORM_WEB, OWN_WEB);
    SAME(FX_COMPILER_MSVC, OWN_MSVC);
    SAME(FX_COMPILER_GNU, OWN_GNU);
    SAME(FX_COMPILER_CLANG, OWN_CLANG);
    FX_CHECK(!FX_PLATFORM_ANDROID || FX_PLATFORM_LINUX);

    /* Spelled out as the header spells them, and expanded the same way (with
       MinGW's headers, __declspec is itself a macro). */
    const char *exported = FX_PLATFORM_WINDOWS ? TEXT(__declspec(dllexport))
                         : FX_COMPILER_GNU     ? TEXT(__attribute__((visibility("default"))))
                                               : "";
    const char *imported = FX_PLATFORM_WINDOWS ? TEXT(__declspec(dllimport)) : "";
    FX_CHECK(strcmp(TEXT(FX_EXPORT), exported) == 0);
    FX_CHECK(strcmp(TEXT(FX_IMPORT), imported) == 0);
    FX_CHECK(strcmp(TEXT(FX_DEMO_API), exported) == 0);

    FX_REQUIRE(fx_demo_twice(21) == 42);
    FX_CHECK(thrice(14) == 42);
    FX_CHECK(cold(-42) == 42);
    FX_CHECK(FX_LIKELY(thrice(1) == 3) && !FX_UNLIKELY(0) && FX_LIKELY(7) == 1);
    return fx_test_result("fluxion_basics.h");
}
