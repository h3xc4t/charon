const std = @import("std");
const charon = @import("charon.zig");
const Engine = charon.Engine;
const Io = std.Io;
const testing = std.testing;
const io = testing.io;

const hour: Io.Duration = .fromSeconds(3600);

test "files" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buffer, ".zig-cache/tmp/{s}/file", .{&tmp.sub_path});

    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    try testing.expect(try engine.supports("Read"));
    try testing.expectError(error.NotFound, engine.supports("read"));
    const missing = engine.open(path, .{ .read = true });
    try testing.expectError(error.NotFound, missing.get());
    try testing.expect(missing.failed.os_code != 0);
    try testing.expectError(error.InvalidInput, engine.open("a\x00b", .{ .read = true }).get());

    const mode: charon.File.Mode = .{ .read = true, .write = true, .create = true, .exclusive = true };
    const file = try engine.open(path, mode).get();
    try testing.expectError(error.AlreadyExists, engine.open(path, mode).get());
    try testing.expectEqual(14, try (try file.write(io, "carried across", 0)).get());
    var buffer: [100]u8 = undefined;
    const len = try (try file.read(io, &buffer, 8)).get();
    try testing.expectEqualStrings("across", buffer[0..len]);
    try testing.expectEqual(0, try (try file.read(io, &buffer, 1000)).get());
    try testing.expectEqual(0, try (try file.read(io, &.{}, 0)).get());
    try testing.expectEqual(0, try (try file.write(io, "", 0)).get());
    try testing.expectError(error.InvalidInput, (try file.read(io, &buffer, std.math.maxInt(u64))).get());
    try file.close();
    try testing.expectError(error.BadDescriptor, file.close());
    try testing.expectError(error.BadDescriptor, (try file.read(io, &buffer, 0)).get());
}

test "canceling a task cancels its operation" {
    var engine: Engine = undefined;
    try engine.init(io, .{ .capacity = 1 });
    defer engine.deinit(io);
    for (0..200) |turn| {
        var task = try io.concurrent(Engine.sleep, .{ &engine, io, hour });
        // Before, during and after the submission.
        if (turn % 2 == 0) try std.Thread.yield();
        if (turn % 10 == 0) try io.sleep(.fromMilliseconds(1), .awake);
        try testing.expectError(error.Canceled, task.cancel(io));
        // Its place is free again.
        try (try engine.sleep(io, .zero)).get();
    }
}

test "the end of the engine ends what runs" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    var tasks: [8]Io.Future(Io.Cancelable!charon.Outcome(void)) = undefined;
    for (&tasks) |*task| task.* = try io.concurrent(Engine.sleep, .{ &engine, io, hour });
    // Until all of them wait.
    while (true) {
        engine.mutex.lockUncancelable(io);
        const count = engine.waiting.len();
        engine.mutex.unlock(io);
        if (count == tasks.len) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    // A listed call may not have started yet. The engine then refuses it.
    _ = engine.native.shutdown();
    for (&tasks) |*task| {
        const outcome = try task.await(io);
        const kind = outcome.failed.kind;
        try testing.expect(kind == .canceled or kind == .closed);
    }
    engine.deinit(io);
}

fn sleepOften(engine: *Engine) !void {
    for (0..200) |_| try (try engine.sleep(io, .fromNanoseconds(1000))).get();
}

test "many tasks" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var tasks: [16]Io.Future(@typeInfo(@TypeOf(sleepOften)).@"fn".return_type.?) = undefined;
    for (&tasks) |*task| task.* = try io.concurrent(sleepOften, .{&engine});
    for (&tasks) |*task| try task.await(io);
}

fn sleepOnceThereIsRoom(engine: *Engine) Io.Cancelable!void {
    while (true) {
        const outcome = try engine.sleep(io, hour);
        if (outcome == .completed or outcome.failed.kind != .busy) return;
    }
}

test "a full engine is busy" {
    var engine: Engine = undefined;
    try engine.init(io, .{ .capacity = 1 });
    defer engine.deinit(io);
    var task = try io.concurrent(sleepOnceThereIsRoom, .{&engine});
    while ((try engine.sleep(io, .zero)).get()) |_| {} else |failed| {
        try testing.expectEqual(error.Busy, failed);
    }
    try testing.expectError(error.Canceled, task.cancel(io));
}
