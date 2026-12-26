const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sanitize = b.option(bool, "sanitize-thread", "Look for data races");
    const header = b.addTranslateC(.{
        .root_source_file = b.path("src/charon.h"),
        .target = target,
        .optimize = optimize,
    });
    const charon = b.addModule("charon", .{
        .root_source_file = b.path("src/charon.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_thread = sanitize,
        .imports = &.{.{ .name = "c", .module = header.createModule() }},
    });
    // A program names the directory of the shared library. A checkout has it in ../c.
    const directory = b.option([]const u8, "library-path", "The directory of the shared library");
    const library: std.Build.LazyPath =
        if (directory) |path| .{ .cwd_relative = path } else b.path("../c/target/release");
    charon.addLibraryPath(library);
    if (target.result.os.tag == .windows) {
        // The import library. The plain name would take the static one, built for MSVC.
        charon.addObjectFile(library.path(b, "charon_c.dll.lib"));
    } else {
        charon.addRPath(library);
        charon.linkSystemLibrary("charon_c", .{});
    }

    // The tests need the files of a checkout.
    if (b.pkg_hash.len != 0) return;
    charon.addAnonymousImport("vectors", .{ .root_source_file = b.path("../c/tests/vectors.txt") });

    const tests = b.addTest(.{ .root_module = charon });
    const run = b.addRunArtifact(tests);
    const step = b.step("test", "Run the tests");
    step.dependOn(&run.step);
    const signals = b.addExecutable(.{
        .name = "signals",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/signals.zig"),
            .target = target,
            .optimize = optimize,
            .sanitize_thread = sanitize,
            .imports = &.{.{ .name = "charon", .module = charon }},
        }),
    });
    step.dependOn(&b.addRunArtifact(signals).step);
}
