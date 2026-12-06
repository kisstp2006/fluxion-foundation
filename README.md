# Fluxion Foundation

What the Fluxion C cores share, so that none of them defines it for itself:
which platform and compiler a core is built for, how a shared library exports
its API, what the optimiser is told about inlining and branches, the C
library's headers where a core is built without one, and the checks its C
tests are written with. Headers only:
nothing here is compiled into a library or linked.

## Layout

| Where | What |
| --- | --- |
| `Code/Foundation/Basics/` | `fluxion_basics.h`: `FX_PLATFORM_*`, `FX_COMPILER_*`, `FX_EXPORT`, `FX_IMPORT`, `FX_ALWAYS_INLINE`, `FX_NOINLINE`, `FX_LIKELY`, `FX_UNLIKELY`, `FX_MAYBE_UNUSED`. |
| `Code/Foundation/Basics/freestanding/` | `string.h`, `math.h`, `stdlib.h`, `mm_malloc.h`: what a core takes from the C library where there is none (a browser build, a static core). |
| `Code/Foundation/Testing/` | `fluxion_test.h`: `FX_CHECK`, `FX_REQUIRE`, `fx_test_result`. |
| `UnitTests/FoundationTest/Basics/` | The tests of the above. |

## The platform and the compiler

Every `FX_PLATFORM_*` and `FX_COMPILER_*` is defined, as 1 or 0, and is tested
with `#if`. Each is exactly one of the compiler's own macros: `WINDOWS`
(`_WIN32`), `LINUX` (`__linux__`, so Android too), `ANDROID`, `APPLE`, `WEB`
(`__wasm__`); `MSVC` (`_MSC_VER`), `GNU` (`__GNUC__`, so Clang too), `CLANG`.

## A library's export macro

Each library keeps its own macro, so one library's shared build can call
another's; Basics only says what exporting and importing are:

```c
#include "fluxion_basics.h"

#if !defined(FX_HASH_SHARED)
# define FX_HASH_API
#elif defined(FX_HASH_BUILD)
# define FX_HASH_API FX_EXPORT
#else
# define FX_HASH_API FX_IMPORT
#endif
```

## From a library's build

```zig
// build.zig.zon: .fluxion_foundation = .{ .url = "...", .hash = "..." },
const foundation = b.dependency("fluxion_foundation", .{});
module.addIncludePath(foundation.path("Code/Foundation/Basics"));
if (no_libc) module.addIncludePath(foundation.path("Code/Foundation/Basics/freestanding"));
c_tests.addIncludePath(foundation.path("Code/Foundation/Testing"));
```

A library that installs its header installs `fluxion_basics.h` beside it,
since its header includes it.

## Build

```bash
zig build test   # the Basics against the compiler, and the freestanding headers built for wasm32
```

## Licence

Boost Software License 1.0. See `LICENSE`.
