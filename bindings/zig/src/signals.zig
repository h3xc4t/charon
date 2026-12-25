//! A program that waits for signals to itself. It is no test, because the runner of those has threads
//! that do not block the signals.

const std = @import("std");
const charon = @import("charon");

pub fn main(init: std.process.Init) !void {
    if (@import("builtin").os.tag == .windows) return;
    try charon.blockSignals(&.{ .terminate, .quit });
    // Its threads start after that.
    var threaded: std.Io.Threaded = .init(init.gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var engine: charon.Engine = undefined;
    try engine.init(io, .{ .quirks = .{ .signal_wait_may_block = true } });
    defer engine.deinit(io);

    const child = try (try engine.spawn(io, .{
        .program = "/bin/sh",
        .arguments = "-c\x00kill -TERM $PPID\x00",
    })).get();
    const came = try (try engine.waitSignal(io, &.{ .quit, .terminate })).get();
    if (came.signal != .terminate) return error.WrongSignal;
    if (came.origin) |origin| if (origin.sender != child.id) return error.WrongSender;
    _ = try (try child.wait(io, .reap)).get();

    for ([_][]const charon.Signal{ &.{}, &.{.kill}, &.{charon.realTimeSignal(0)} }) |wrong| {
        const refused = (try engine.waitSignal(io, wrong)).get();
        if (refused != error.InvalidInput) return error.NotRefused;
    }
    var waiting = try io.concurrent(charon.Engine.waitSignal, .{ &engine, io, &.{.quit} });
    if (waiting.cancel(io) != error.Canceled) return error.NotCanceled;
}
