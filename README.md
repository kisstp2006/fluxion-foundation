# Fluxion Foundation

What the Fluxion C cores share, so that none of them defines it for itself:
which platform and compiler a core is built for, how a shared library exports
its API, what the optimiser is told about inlining and branches, the C
library's headers where a core is built without one, the checks its C tests
are written with, and the cryptography and compression more than one core
needs. Headers only: nothing here is compiled into a library or linked.

## Layout

| Where | What |
| --- | --- |
| `Code/Foundation/Basics/` | `fluxion_basics.h`: `FX_PLATFORM_*`, `FX_COMPILER_*`, `FX_EXPORT`, `FX_IMPORT`, `FX_ALWAYS_INLINE`, `FX_NOINLINE`, `FX_LIKELY`, `FX_UNLIKELY`, `FX_MAYBE_UNUSED`. |
| `Code/Foundation/Basics/freestanding/` | `string.h`, `math.h`, `stdlib.h`, `mm_malloc.h`: what a core takes from the C library where there is none (a browser build, a static core). |
| `Code/Foundation/Testing/` | `fluxion_test.h`: `FX_CHECK`, `FX_REQUIRE`, `fx_test_result`. |
| `Code/Foundation/Crypto/` | `fluxion_crypto.h`: SHA-256 (on the SHA extensions where the processor has them), SHA-512, HMAC-SHA256 and HKDF, AES-256-GCM (on AES-NI and carry-less multiplication where it has them), X25519 and Ed25519. |
| `Code/Foundation/Compression/` | `fluxion_deflate.h`: raw deflate both ways, `fx_inflate` and `fx_deflate`, for whole buffers, into tables the caller keeps. |
| `UnitTests/FoundationTest/` | The tests of the above: the standards' own vectors, and each fast path against the portable one. |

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

## Crypto and compression

Every function is `static inline` in its header, so a core includes it and the
compiler keeps what it calls. The processor is asked once whether it has the
SHA, AES and carry-less multiplication instructions; without them, and off
x86, portable code gives the same bytes. Both need GCC or Clang, for 128-bit
integers and the instructions' target attributes.

```c
#include "fluxion_crypto.h"
#include "fluxion_deflate.h"

uint8_t digest[32];
fx_crypto_sha256(digest, bytes, len);

fx_crypto_aes_gcm key;
fx_crypto_aes_gcm_init(&key, secret);
fx_crypto_aes_gcm_seal(&key, sealed, tag, plain, len, path, path_len, nonce);

static fx_deflate_state packer;   /* about 450 KiB, kept between calls */
size_t packed_len = fx_deflate(&packer, plain, len, packed, fx_deflate_bound(len));
```

## From a library's build

```zig
// build.zig.zon: .fluxion_foundation = .{ .url = "...", .hash = "..." },
const foundation = b.dependency("fluxion_foundation", .{});
module.addIncludePath(foundation.path("Code/Foundation/Basics"));
if (no_libc) module.addIncludePath(foundation.path("Code/Foundation/Basics/freestanding"));
c_tests.addIncludePath(foundation.path("Code/Foundation/Testing"));
module.addIncludePath(foundation.path("Code/Foundation/Crypto"));        // if it uses them
module.addIncludePath(foundation.path("Code/Foundation/Compression"));
```

A library that installs its header installs `fluxion_basics.h` beside it,
since its header includes it.

## Build

```bash
zig build test   # the Basics against the compiler, the freestanding headers built for wasm32, the crypto and deflate tests
```

## Licence

MIT OR Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
