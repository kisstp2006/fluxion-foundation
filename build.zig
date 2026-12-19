// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");

const c_flags = [_][]const u8{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wundef" };

// What the Fluxion C cores share. A library takes it as a dependency and adds
// the directories its C build needs:
//
//     const foundation = b.dependency("fluxion_foundation", .{});
//     module.addIncludePath(foundation.path("Code/Foundation/Basics"));
//
//   Code/Foundation/Basics               fluxion_basics.h: platform, compiler,
//                                        exports, inlining
//   Code/Foundation/Basics/freestanding  the C library's headers, where a
//                                        core is built without one
//   Code/Foundation/Testing              fluxion_test.h: the C tests' checks
//   Code/Foundation/Crypto               fluxion_crypto.h: SHA-2, HMAC, HKDF,
//                                        AES-256-GCM, X25519, Ed25519
//   Code/Foundation/Compression          fluxion_deflate.h: raw deflate both
//                                        ways
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // zig build test: the Basics against the compiler, and the freestanding
    // headers compiled for a browser, where they are used.
    const test_step = b.step("test", "Run the Basics tests and compile the freestanding headers for wasm32");
    const tests = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    tests.addIncludePath(b.path("Code/Foundation/Basics"));
    tests.addIncludePath(b.path("Code/Foundation/Testing"));
    tests.addCSourceFile(.{ .file = b.path("UnitTests/FoundationTest/Basics/basics_test.c"), .flags = &c_flags });
    test_step.dependOn(&b.addRunArtifact(b.addExecutable(.{ .name = "fluxion-foundation-tests", .root_module = tests })).step);

    // The crypto and the compression, always optimised: their fast paths are
    // what the tests hold to the portable ones.
    const shared = [_]struct { name: []const u8, dir: []const u8, file: []const u8 }{
        .{ .name = "fluxion-crypto-tests", .dir = "Code/Foundation/Crypto", .file = "UnitTests/FoundationTest/Crypto/crypto_test.c" },
        .{ .name = "fluxion-deflate-tests", .dir = "Code/Foundation/Compression", .file = "UnitTests/FoundationTest/Compression/deflate_test.c" },
    };
    for (shared) |t| {
        const m = b.createModule(.{ .target = target, .optimize = if (optimize == .debug) .safe else optimize, .link_libc = true });
        m.addIncludePath(b.path("Code/Foundation/Basics"));
        m.addIncludePath(b.path("Code/Foundation/Testing"));
        m.addIncludePath(b.path(t.dir));
        m.addCSourceFile(.{ .file = b.path(t.file), .flags = &c_flags });
        test_step.dependOn(&b.addRunArtifact(b.addExecutable(.{ .name = t.name, .root_module = m })).step);
    }

    const wasm = b.createModule(.{
        .target = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding }),
        .optimize = .small,
    });
    wasm.addIncludePath(b.path("Code/Foundation/Basics"));
    wasm.addIncludePath(b.path("Code/Foundation/Basics/freestanding"));
    wasm.addCSourceFile(.{ .file = b.path("UnitTests/FoundationTest/Basics/freestanding_test.c"), .flags = &c_flags });
    test_step.dependOn(&b.addObject(.{ .name = "fluxion-foundation-freestanding", .root_module = wasm }).step);
}
