const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sanitize = b.option(bool, "sanitize-thread", "Look for data races");
    const header = b.addTranslateC(.{
        .root_source_file = b.path("../c/include/charon.h"),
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
    const library = b.path("../c/target/release");
    charon.addLibraryPath(library);
    if (target.result.os.tag == .windows) {
        // The import library. The plain name would take the static one, built for MSVC.
        charon.addObjectFile(b.path("../c/target/release/charon_c.dll.lib"));
    } else {
        charon.addRPath(library);
        charon.linkSystemLibrary("charon_c", .{});
    }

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
