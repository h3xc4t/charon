# Zig quickstart

Needs Zig 0.17.1. In an empty directory, make a project and add the package. The
program links to the C library of the
[release](https://github.com/h3xc4t/charon/releases):

```sh
zig init --minimal
zig fetch --save=charon https://github.com/h3xc4t/charon/releases/download/v0.1.1/charon-zig-0.1.1.tar.gz
SYSTEM=linux-x64   # or another of the release, such as linux-musl-arm64 or darwin-arm64
mkdir native
curl -fsSL https://github.com/h3xc4t/charon/releases/download/v0.1.1/charon-c-0.1.1-$SYSTEM.tar.gz |
  tar xz -C native --strip-components 1
```

Put this in `build.zig`:

```zig
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const path = b.option([]const u8, "library-path", "Directory of libcharon_c").?;
    const charon = b.dependency("charon", .{ .target = target, .@"library-path" = path });
    const program = b.addExecutable(.{ .name = "hello", .root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .imports = &.{.{ .name = "charon", .module = charon.module("charon") }},
    }) });
    b.step("run", "Run the program").dependOn(&b.addRunArtifact(program).step);
}
```

And this in `src/main.zig`:

```zig
const std = @import("std");
const charon = @import("charon");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var engine: charon.Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);

    // The outer `try` is for cancelation, and `get` turns a failure into an error.
    const mode: charon.File.Mode = .{ .read = true, .write = true, .create = true, .truncate = true };
    const file = try (try engine.open(io, .of("notes.txt"), mode)).get();
    _ = try (try file.write(io, "hello from charon\n", 0)).get();
    var buffer: [64]u8 = undefined;
    const len = try (try file.read(io, &buffer, 0)).get();
    try file.close();
    try std.Io.File.stdout().writeStreamingAll(io, buffer[0..len]);

    // Canceling a task cancels its operation.
    var nap = try io.concurrent(charon.Engine.sleep, .{ &engine, io, .fromSeconds(60) });
    try (try engine.sleep(io, .fromMilliseconds(100))).get();
    if (nap.cancel(io)) |_| return error.Unexpected else |_| {}
    try std.Io.File.stdout().writeStreamingAll(io, "canceled after 100 ms\n");
}
```

```sh
zig build run -Dlibrary-path="$PWD/native/lib"
```

Next: the [Zig binding](../../bindings/zig/README.md).
