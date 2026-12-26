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
    const missing = try engine.open(io, .of(path), .{ .read = true });
    try testing.expectError(error.NotFound, missing.get());
    try testing.expect(missing.failed.os_code != 0);
    try testing.expectError(error.InvalidInput, (try engine.open(io, .of("a\x00b"), .{ .read = true })).get());

    const mode: charon.File.Mode = .{ .read = true, .write = true, .create = true, .exclusive = true };
    const file = try (try engine.open(io, .of(path), mode)).get();
    try testing.expectError(error.AlreadyExists, (try engine.open(io, .of(path), mode)).get());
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

test "canceling races with the end" {
    var engine: Engine = undefined;
    try engine.init(io, .{ .capacity = 1 });
    defer engine.deinit(io);
    for (0..200) |turn| {
        var task = try io.concurrent(Engine.sleep, .{ &engine, io, .fromNanoseconds(@intCast(turn * 1000)) });
        if (turn % 2 == 0) try std.Thread.yield();
        if (task.cancel(io)) |ended| try ended.get() else |err| try testing.expectEqual(error.Canceled, err);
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

test "paths start at an open directory" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const base = try std.fmt.bufPrint(&path_buffer, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);

    const top = try (try engine.open(io, .of(base), .{ .read = true })).get();
    try (try engine.createDirectory(io, top.at("d"))).get();
    const mode: charon.File.Mode = .{ .write = true, .create = true, .exclusive = true };
    const file = try (try engine.open(io, top.at("a"), mode)).get();
    try testing.expectError(error.AlreadyExists, (try engine.open(io, top.at("a"), mode)).get());
    try testing.expectError(error.NotADirectory, (try engine.createDirectory(io, file.at("b"))).get());
    try (try file.truncate(io, 12)).get();
    try (try file.syncData(io)).get();
    try (try file.sync(io)).get();
    const found = try (try engine.stat(io, top.at("a"), .follow)).get();
    try testing.expectEqual(12, found.size.?);
    try testing.expectEqual(.file, found.kind.?);
    try testing.expect(found.modified != null);
    try (try file.closeWait(io)).get();
    try testing.expectError(error.BadDescriptor, (try file.closeWait(io)).get());

    try (try engine.rename(io, top.at("a"), top.at("b"))).get();
    try (try engine.link(io, top.at("b"), top.at("c"), .follow)).get();
    if (@import("builtin").os.tag != .windows) {
        try (try engine.symlink(io, "b", top.at("s"))).get();
        const link = try (try engine.stat(io, top.at("s"), .no_follow)).get();
        try testing.expectEqual(.symlink, link.kind.?);
        try (try engine.removeFile(io, top.at("s"))).get();
    }
    for ([_][]const u8{ "b", "c" }) |name| try (try engine.removeFile(io, top.at(name))).get();
    try (try engine.removeDirectory(io, top.at("d"))).get();
    try testing.expectError(error.NotFound, (try engine.stat(io, top.at("b"), .follow)).get());
    var left = tmp.dir.iterate();
    try testing.expectEqual(null, try left.next(io));
}

/// Not every system and file system has each operation.
fn optional(outcome: charon.Outcome(void)) !bool {
    outcome.get() catch |failed| {
        try testing.expectEqual(error.Unsupported, failed);
        return false;
    };
    return true;
}

test "locks, attributes and space" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buffer, ".zig-cache/tmp/{s}/file", .{&tmp.sub_path});
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);

    const one = try (try engine.open(io, .of(path), .{ .read = true, .write = true, .create = true })).get();
    const two = try (try engine.open(io, .of(path), .{ .read = true, .write = true })).get();
    try (try one.lock(io, .{}, .{ .no_wait = true })).get();
    const shared: charon.File.LockMode = .{ .shared = true, .no_wait = true };
    try testing.expectError(error.WouldBlock, (try two.lock(io, .{}, shared)).get());
    try (try one.unlock(io, .{})).get();
    try (try two.lock(io, .{}, shared)).get();

    _ = try optional(try one.syncRange(io, .{}, .{ .write = true }));
    _ = try optional(try one.advise(io, .{}, .random));
    _ = try optional(try one.allocate(io, .{ .len = 4096 }, .keep_size));
    if (try optional(try one.setAttribute(io, "user.charon", "abc", .set))) {
        var buffer: [16]u8 = undefined;
        const len = try (try one.attribute(io, "user.charon", &buffer)).get();
        try testing.expectEqualStrings("abc", buffer[0..len]);
        const again = try (try engine.attribute(io, path, "user.charon", &buffer)).get();
        try testing.expectEqualStrings("abc", buffer[0..again]);
        const twice = try engine.setAttribute(io, path, "user.charon", "", .create);
        try testing.expectError(error.AlreadyExists, twice.get());
    }
}

test "a canceled open gives its place back" {
    var engine: Engine = undefined;
    try engine.init(io, .{ .capacity = 1 });
    defer engine.deinit(io);
    for (0..200) |turn| {
        var task = try io.concurrent(Engine.open, .{ &engine, io, .of("."), .{ .read = true } });
        if (turn % 2 == 0) try std.Thread.yield();
        const outcome = task.cancel(io) catch continue;
        // It may have ended first.
        if (outcome == .completed) try outcome.completed.close();
    }
    const file = try (try engine.open(io, .of("."), .{ .read = true })).get();
    try file.close();
}

test "settings" {
    var engine: Engine = undefined;
    try engine.init(io, .{
        .quirks = .{ .dns_may_block = true, .pool_may_wait = true },
        .backends = .{
            .linux_epoll = true,
            .darwin_kqueue = true,
            .bsd_kqueue = true,
            .win_iocp = true,
        },
        .ring_entries = 8,
        .elastic_workers = 2,
        .elastic_idle_ms = 1,
    });
    defer engine.deinit(io);
    // Only the workers and io_uring can open a file.
    const refused = try engine.open(io, .of("."), .{ .read = true });
    try testing.expectError(error.Unsupported, refused.get());
}

test "vectored" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buffer, ".zig-cache/tmp/{s}/file", .{&tmp.sub_path});
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    const file = try (try engine.open(io, .of(path), .{ .read = true, .write = true, .create = true })).get();

    try testing.expectEqual(6, try (try file.writeVectored(io, &.{ "one", "two" }, 0)).get());
    var first: [4]u8 = undefined;
    var second: [9]u8 = undefined;
    try testing.expectEqual(6, try (try file.readVectored(io, &.{ &first, &second }, 0)).get());
    try testing.expectEqualStrings("onet", &first);
    try testing.expectEqualStrings("wo", second[0..2]);
    const many: [charon.File.max_parts + 1][]const u8 = @splat("x");
    try testing.expectError(error.InvalidInput, (try file.writeVectored(io, &many, 0)).get());
    try testing.expectError(error.InvalidInput, (try file.writeVectored(io, &.{}, 0)).get());

    try testing.expectEqual(null, try file.directAlignment().get());
    const copied = try file.copyRange(io, 10, file, 0, 3);
    if (try engine.supports("CopyFileRange")) {
        try testing.expectEqual(3, try copied.get());
    } else {
        try testing.expectError(error.Unsupported, copied.get());
    }
    try testing.expectEqual(3, try (try file.transfer(io, 10, file, 0, 3)).get());
    try file.close();
    try testing.expectError(error.BadDescriptor, file.directAlignment().get());
}

test "a failed transfer tells what is lost" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var buffer: [200]u8 = undefined;
    var engine: Engine = undefined;
    try engine.init(io, .{ .quirks = .{ .pool_may_wait = true } });
    defer engine.deinit(io);
    try (try openNew(&engine, &buffer, &scratch)).close();
    const path = try std.fmt.bufPrint(&buffer, ".zig-cache/tmp/{s}/file", .{scratch.sub_path});
    const file = try (try engine.open(io, .of(path), .{ .read = true })).get();
    const pipe = try (try engine.pipe(io)).get();
    try testing.expectEqual(4, try (try pipe.writer.write(io, "gone", null)).get());
    const failure = switch (try file.transfer(io, 0, pipe.reader, null, 4)) {
        .completed => return error.NoFailure,
        .failed => |failure| failure,
    };
    try testing.expectEqual(0, failure.transferred);
    // A system that moves the bytes itself refuses before it takes them.
    if (failure.effect == .none) {
        try testing.expectEqual(0, failure.lost);
        var left: [9]u8 = undefined;
        try testing.expectEqual(4, try (try pipe.reader.read(io, &left, null)).get());
        try testing.expectEqualStrings("gone", left[0..4]);
    } else {
        try testing.expectEqual(.partial_loss, failure.effect);
        try testing.expectEqual(4, failure.lost);
    }
}

test "sockets" {
    const Address = charon.Address;
    const Socket = charon.Socket;
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    const listener = try (try Socket.open(&engine, io, .ipv4, .stream, .{ .reuse_address = true })).get();
    try (try listener.bind(io, .{ .ipv4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } })).get();
    try (try listener.listen(io, 8)).get();
    const address = try listener.localAddress();
    try testing.expectEqual([4]u8{ 127, 0, 0, 1 }, address.ipv4.bytes);

    const client = try (try Socket.open(&engine, io, .ipv4, .stream, .{ .no_delay = true })).get();
    try testing.expectError(error.NotConnected, client.peerAddress());
    try (try client.connect(io, address)).get();
    const server = try (try listener.accept(io)).get();
    try testing.expectEqual(try client.localAddress(), try server.peerAddress());

    const sent = if (try engine.supports("Send"))
        try client.send(io, "hello")
    else
        try client.file.write(io, "hello", null);
    try testing.expectEqual(5, try sent.get());
    if (try engine.supports("PollReady")) {
        try testing.expect((try (try server.file.poll(io, .{ .read = true })).get()).read);
    }
    var buffer: [100]u8 = undefined;
    const len = try (try server.receive(io, &buffer)).get();
    try testing.expectEqualStrings("hello", buffer[0..len]);
    try (try client.shutdown(io, .send)).get();
    try testing.expectEqual(0, try (try server.receive(io, &buffer)).get());

    var task = try io.concurrent(Socket.accept, .{ listener, io });
    try io.sleep(.fromMilliseconds(5), .awake);
    try testing.expectError(error.Canceled, task.cancel(io));

    try testing.expectError(error.InvalidInput, Address.unixPath(&@as([109]u8, @splat('a'))));
    try testing.expectError(error.InvalidInput, (try client.connect(io, .unnamed)).get());
    try client.close();
    try server.close();
    try listener.close();
}

test "datagrams, names and options" {
    const Address = charon.Address;
    const Socket = charon.Socket;
    var engine: Engine = undefined;
    try engine.init(io, .{ .quirks = .{ .dns_may_block = true } });
    defer engine.deinit(io);
    var room: [16]Address = undefined;
    const found = try (try engine.resolve(io, "127.0.0.1", 7, null, &room)).get();
    try testing.expectEqual(Address{ .ipv4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 7 } }, found[0]);
    try testing.expectError(error.InvalidInput, (try engine.resolve(io, "a", 0, .unix, &room)).get());

    const stream = try (try Socket.open(&engine, io, .ipv4, .stream, .{})).get();
    try (try stream.setOption(io, .ttl, 9)).get();
    try (try stream.setOption(io, .receive_low, 2)).get();
    try testing.expectError(error.InvalidInput, (try stream.setOptionName(io, .congestion, "")).get());
    if (@import("builtin").os.tag == .linux)
        try (try stream.setOptionName(io, .congestion, "cubic")).get()
    else
        try testing.expectError(error.Unsupported, (try stream.setOptionName(io, .tcp_stack, "freebsd")).get());
    try (try stream.setOption(io, .linger, Socket.linger_off)).get();
    try testing.expectError(error.InvalidInput, (try stream.setOption(io, .ttl, 256)).get());
    try stream.close();

    const probes: Socket.Setting = .{ .number = .{ .keep_alive_count, 4 } };
    const set = try (try Socket.openWithSettings(&engine, io, .ipv4, .stream, .{}, &.{ probes, .{ .number = .{ .no_delay, 1 } } })).get();
    try set.close();
    const device = try Socket.openWithSettings(&engine, io, .ipv4, .stream, .{}, &.{.{ .name = .{ .device, "lo" } }});
    if (@import("builtin").os.tag == .linux)
        try (try device.get()).close()
    else
        try testing.expectError(error.Unsupported, device.get());
    for ([_][]const Socket.Setting{
        &.{ probes, probes },
        &.{.{ .number = .{ .multicast_ttl, 256 } }},
        &.{.{ .name = .{ .device, "" } }},
        &.{.{ .multicast_group = .{ .address = &.{ 10, 1, 2, 3 } } }},
    }) |wrong|
        try testing.expectError(error.InvalidInput, (try Socket.openWithSettings(&engine, io, .ipv4, .stream, .{}, wrong)).get());
    const group: Socket.Setting = .{ .multicast_group = .{ .address = &.{ 239, 1, 2, 3 }, .interface = 0x7f000001 } };
    try (try (try Socket.openWithSettings(&engine, io, .ipv4, .datagram, .{}, &.{group})).get()).close();

    const linux = @import("builtin").os.tag == .linux;
    const receiver = try (try Socket.openWithSettings(&engine, io, .ipv4, .datagram, .{}, &.{
        .{ .number = .{ .report_hop_limit, 1 } },
        .{ .number = .{ .report_traffic_class, 1 } },
        .{ .number = .{ .report_timestamp, 1 } },
        .{ .number = .{ .report_destination, 1 } },
    })).get();
    const home: Address = .{ .ipv4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    try (try receiver.bind(io, home)).get();
    const from: []const Socket.Setting = &.{ .{ .number = .{ .ttl, 9 } }, .{ .number = .{ .transmit_reports, 1 } } };
    const sender = try (try Socket.openWithSettings(&engine, io, .ipv4, .datagram, .{}, from[0..if (linux) 2 else 1])).get();
    try (try sender.sendMessage(io, "hello", try receiver.localAddress(), .{ .source = home })).get();
    var bytes: [9]u8 = undefined;
    const message = try (try receiver.receiveFrom(io, &bytes)).get();
    try testing.expectEqual(5, message.len);
    try testing.expectEqual(9, message.details.hop_limit);
    try testing.expectEqual(0, message.details.traffic_class);
    try testing.expectEqual(home, message.details.destination);
    try testing.expectEqual(0, message.details.segment_size);
    try testing.expect(message.details.timestamp.? > 1_700_000_000_000_000_000);
    const report = try sender.receiveTransmitReport(io);
    if (linux) {
        const sent = (try report.get()).?;
        try testing.expectEqual(0, sent.id);
        try testing.expect(sent.time > 1_700_000_000_000_000_000);
    } else try testing.expectError(error.Unsupported, report.get());
    try testing.expectError(error.InvalidInput, (try sender.sendMessage(io, "", null, .{ .interface = 1 })).get());
    try receiver.close();
    try sender.close();

    const socket = try (try Socket.open(&engine, io, .ipv4, .datagram, .{})).get();
    found[0].ipv4.port = 0;
    try (try socket.bind(io, found[0])).get();
    const own = try socket.localAddress();
    try (try socket.sendTo(io, "hello", own)).get();
    var buffer: [2]u8 = undefined;
    const received = try (try socket.receiveFrom(io, &buffer)).get();
    try testing.expectEqual(Socket.Received{ .len = 2, .from = own, .truncated = true }, received);
    try (try socket.connect(io, own)).get();
    try (try socket.sendTo(io, "", null)).get();
    try testing.expectEqual(0, (try (try socket.receiveFrom(io, &buffer)).get()).len);
    try socket.close();
}

test "zero-copy sends" {
    const Socket = charon.Socket;
    var engine: Engine = undefined;
    try engine.init(io, .{ .quirks = .{ .copy_zero_copy_send = true } });
    defer engine.deinit(io);
    const socket = try (try Socket.open(&engine, io, .ipv4, .datagram, .{})).get();
    try (try socket.bind(io, .{ .ipv4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } })).get();
    const own = try socket.localAddress();
    var buffer: [9]u8 = undefined;
    try (try socket.sendToZeroCopy(io, "to", own)).get();
    try testing.expectEqual(2, (try (try socket.receiveFrom(io, &buffer)).get()).len);
    try (try socket.connect(io, own)).get();
    try (try socket.sendToZeroCopy(io, "peer", null)).get();
    try testing.expectEqual(4, (try (try socket.receiveFrom(io, &buffer)).get()).len);
    try testing.expectEqual(5, try (try socket.sendZeroCopy(io, "hello")).get());
    try testing.expectEqual(5, (try (try socket.receiveFrom(io, &buffer)).get()).len);
    try testing.expectEqualStrings("hello", buffer[0..5]);
}

test "child processes" {
    // The children are shells.
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    const input = try (try engine.pipe(io)).get();
    const output = try (try engine.pipe(io)).get();
    const script = "cat; echo \" $1 $2 $CHARON_TEST $PWD\"; exit 7";
    const child = try (try engine.spawn(io, .{
        .program = "/bin/sh",
        .arguments = "-c\x00" ++ script ++ "\x00sh\x00\x00two words\x00",
        .environment = "CHARON_TEST=a=b\x00PATH=/usr/bin:/bin\x00",
        .directory = "/usr",
        .stdin = input.reader,
        .stdout = output.writer,
        .stderr = output.writer,
    })).get();
    try testing.expect(child.id != 0);
    try testing.expectError(error.BadDescriptor, input.reader.close());
    try writeAll(input.writer, "hello");
    var buffer: [100]u8 = undefined;
    var len: usize = 0;
    while (true) {
        const part = try (try output.reader.read(io, buffer[len..], null)).get();
        if (part == 0) break;
        len += part;
    }
    try testing.expectEqualStrings("hello  two words a=b /usr\n", buffer[0..len]);
    try testing.expectEqual(charon.Child.Exit{ .code = 7 }, try (try child.wait(io, .observe)).get());
    try testing.expectEqual(charon.Child.Exit{ .code = 7 }, try (try child.wait(io, .reap)).get());
    try testing.expectError(error.BadDescriptor, child.sendSignal(.kill));

    const pipe = try (try engine.pipe(io)).get();
    const sleeper = try (try engine.spawn(io, .{ .program = "/bin/cat", .stdin = pipe.reader })).get();
    var waiting = try io.concurrent(charon.Child.wait, .{ sleeper, io, .reap });
    try (try engine.sleep(io, .fromMilliseconds(10))).get();
    try testing.expectError(error.Busy, sleeper.sendSignal(.kill));
    try testing.expectError(error.Canceled, waiting.cancel(io));
    try sleeper.sendSignal(.kill);
    try testing.expectEqual(charon.Child.Exit{ .signal = 9 }, try (try sleeper.wait(io, .reap)).get());
    try pipe.writer.close();

    try testing.expectError(error.NotFound, (try engine.spawn(io, .{ .program = "/no such program" })).get());
    try testing.expectError(error.InvalidInput, (try engine.spawn(io, .{ .program = "/bin/cat", .arguments = "no end" })).get());
}

test "pipes" {
    var engine: Engine = undefined;
    try engine.init(io, .{ .capacity = 4, .quirks = .{ .pool_may_wait = true } });
    defer engine.deinit(io);
    // More often than there are places.
    for (0..100) |_| {
        var task = try io.concurrent(Engine.pipe, .{ &engine, io });
        const ends = (task.cancel(io) catch continue).get() catch continue;
        try ends.reader.close();
        try ends.writer.close();
    }
    const one = try (try engine.pipe(io)).get();
    const two = try (try engine.pipe(io)).get();
    try testing.expectError(error.Busy, (try engine.pipe(io)).get());
    _ = try (try one.writer.write(io, "pipe", null)).get();
    var buffer: [100]u8 = undefined;
    if (try engine.supports("Splice")) {
        try testing.expectEqual(4, try (try two.writer.tee(io, one.reader, 100)).get());
        try testing.expectEqual(4, try (try two.writer.splice(io, null, one.reader, null, 100)).get());
        const len = try (try two.reader.read(io, &buffer, null)).get();
        try testing.expectEqualStrings("pipepipe", buffer[0..len]);
    } else {
        try testing.expectError(error.Unsupported, (try two.writer.tee(io, one.reader, 100)).get());
        const len = try (try one.reader.read(io, &buffer, null)).get();
        try testing.expectEqualStrings("pipe", buffer[0..len]);
    }
    for ([_]charon.File{ one.reader, one.writer, two.reader, two.writer }) |end| try end.close();
}

fn listen(engine: *Engine) !charon.Socket {
    const listener = try (try charon.Socket.open(engine, io, .ipv4, .stream, .{ .reuse_address = true })).get();
    try (try listener.bind(io, .{ .ipv4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } })).get();
    try (try listener.listen(io, 64)).get();
    return listener;
}

fn connect(engine: *Engine, listener: charon.Socket) !charon.Socket {
    const client = try (try charon.Socket.open(engine, io, .ipv4, .stream, .{})).get();
    try (try client.connect(io, try listener.localAddress())).get();
    return client;
}

fn writeAll(file: charon.File, data: []const u8) !void {
    var rest = data;
    while (rest.len != 0) rest = rest[try (try file.write(io, rest, null)).get()..];
    try file.close();
}

test "streams give all items in order" {
    const Socket = charon.Socket;
    var engine: Engine = undefined;
    try engine.init(io, .{ .stream_buffers = 8, .stream_buffer_size = 1024 });
    defer engine.deinit(io);
    const listener = try listen(&engine);
    // More than the engine gives without new credit.
    var clients: [40]Socket = undefined;
    var servers: [40]Socket = undefined;
    {
        var connections: charon.Stream(Socket) = undefined;
        try listener.acceptStream(io, testing.allocator, &connections).get();
        defer connections.deinit(io);
        for (&clients, &servers) |*client, *server| {
            client.* = try connect(&engine, listener);
            server.* = (try (try connections.next(io)).get()).?;
        }
        var task = try io.concurrent(charon.Stream(Socket).next, .{ &connections, io });
        try io.sleep(.fromMilliseconds(5), .awake);
        try testing.expectError(error.Canceled, task.cancel(io));
        clients[0].close() catch unreachable;
        servers[0].close() catch unreachable;
        clients[0] = try connect(&engine, listener);
        servers[0] = (try (try connections.next(io)).get()).?;
    }

    var sent: [200_000]u8 = undefined;
    for (&sent, 0..) |*byte, index| byte.* = @intCast(index % 251);
    var writing = try io.concurrent(writeAll, .{ clients[0].file, &sent });
    {
        var parts: charon.Stream([]const u8) = undefined;
        try servers[0].receiveStream(io, testing.allocator, &parts).get();
        defer parts.deinit(io);
        var len: usize = 0;
        while (try (try parts.next(io)).get()) |part| {
            try testing.expectEqualStrings(sent[len..][0..part.len], part);
            len += part.len;
            if (len % 5 == 0) try io.sleep(.fromMilliseconds(1), .awake);
        }
        try testing.expectEqual(sent.len, len);
        try testing.expectEqual(null, try (try parts.next(io)).get());
    }
    try writing.await(io);
    try servers[0].close();

    const ends = try (try engine.pipe(io)).get();
    try writeAll(ends.writer, "pipe");
    var parts: charon.Stream([]const u8) = undefined;
    try ends.reader.readStream(io, testing.allocator, &parts).get();
    try testing.expectEqualStrings("pipe", (try (try parts.next(io)).get()).?);
    parts.deinit(io);
    // Nothing uses it any more.
    try ends.reader.close();
}

test "a stream closes what nobody takes" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    const listener = try listen(&engine);
    var bytes: charon.Stream([]const u8) = undefined;
    try testing.expectError(error.InvalidInput, listener.receiveStream(io, testing.allocator, &bytes).get());
    var connections: charon.Stream(charon.Socket) = undefined;
    try testing.expectError(error.OutOfMemory, listener.acceptStream(io, testing.failing_allocator, &connections).get());

    try listener.acceptStream(io, testing.allocator, &connections).get();
    var clients: [4]charon.Socket = undefined;
    for (&clients) |*client| client.* = try connect(&engine, listener);
    try io.sleep(.fromMilliseconds(20), .awake);
    connections.deinit(io);
    var buffer: [1]u8 = undefined;
    for (clients) |client| {
        try testing.expectEqual(0, try (try client.receive(io, &buffer)).get());
        try client.close();
    }
    try listener.close();
}

test "a stream without memory for an item ends" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    const listener = try listen(&engine);
    var memory = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    var connections: charon.Stream(charon.Socket) = undefined;
    try listener.acceptStream(io, memory.allocator(), &connections).get();
    defer connections.deinit(io);
    // As if the list were full.
    connections.items.mutex.lockUncancelable(io);
    const all = connections.items.queue.buffer;
    connections.items.queue.buffer = all[0..0];
    connections.items.mutex.unlock(io);
    const client = try connect(&engine, listener);
    try testing.expectError(error.OutOfMemory, (try connections.next(io)).get());
    try testing.expectEqual(null, try (try connections.next(io)).get());
    connections.items.queue.buffer = all;
    var buffer: [1]u8 = undefined;
    try testing.expectEqual(0, try (try client.receive(io, &buffer)).get());
}

test "files and sockets arrive" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const Socket = charon.Socket;
    var engine: Engine = undefined;
    try engine.init(io, .{ .quirks = .{ .recv_handles_late_cloexec = true, .unix_path_connect_may_block = true } });
    defer engine.deinit(io);
    // A relative path, because the system limits its length.
    const path = "passing.socket";
    Io.Dir.cwd().deleteFile(io, path) catch {};
    const address: charon.Address = try .unixPath(path);
    const listener = try (try Socket.open(&engine, io, .unix, .stream, .{})).get();
    const client = try (try Socket.open(&engine, io, .unix, .stream, .{})).get();
    try (try listener.bind(io, address)).get();
    try (try listener.listen(io, 1)).get();
    try (try client.connect(io, address)).get();
    try Io.Dir.cwd().deleteFile(io, path);
    const server = try (try listener.accept(io)).get();

    const ends = try (try engine.pipe(io)).get();
    try (try client.sendFiles(io, 200, &.{ ends.writer, client.file })).get();
    try ends.writer.close();
    var room: [Socket.max_files]charon.File = undefined;
    const received = (try (try server.receiveFiles(io, &room)).get()).?;
    try testing.expectEqual(200, received.marker);
    try testing.expectEqual(2, received.files.len);
    try writeAll(received.files[0], "hello");
    var buffer: [9]u8 = undefined;
    try testing.expectEqual(5, try (try ends.reader.read(io, &buffer, null)).get());
    try testing.expectEqualStrings("hello", buffer[0..5]);
    try testing.expectEqual(0, try (try ends.reader.read(io, &buffer, null)).get());
    const copy: Socket = .{ .file = received.files[1] };
    try (try copy.shutdown(io, .send)).get();
    try testing.expectEqual(null, try (try server.receiveFiles(io, &room)).get());

    try (try server.sendFiles(io, 0, &.{ client.file, client.file })).get();
    try testing.expectError(error.LimitReached, (try client.receiveFiles(io, room[0..1])).get());
    try testing.expectError(error.InvalidInput, (try client.receiveFiles(io, room[0..0])).get());
    try testing.expectError(error.InvalidInput, (try server.sendFiles(io, 0, &.{})).get());
    try testing.expectError(error.InvalidInput, (try server.sendFiles(io, 0, &@as([17]charon.File, @splat(client.file)))).get());
}

test "granules hold memory and files" {
    const len = 65536;
    var engine: Engine = undefined;
    try engine.init(io, .{ .quirks = .{
        .lazy_commit = true,
        .decommit_may_lose_granules = true,
        .map_may_lose_granules = true,
    } });
    defer engine.deinit(io);
    try testing.expectError(error.InvalidInput, engine.reserve(3, 1, .memory));
    const memory = try engine.reserve(len, 2, .memory);
    try testing.expectError(error.InvalidInput, (try memory.write(io, 0, "nothing there")).get());
    try (try memory.commit(io, .{ .first = 0, .count = 2 })).get();
    try testing.expectEqual(6, try (try memory.write(io, 0, "memory")).get());
    try (try memory.advise(io, 0, .will_need)).get();

    const path = "granules.file";
    const file = try (try engine.open(io, .of(path), .{ .read = true, .write = true, .create = true })).get();
    defer Io.Dir.cwd().deleteFile(io, path) catch {};
    try testing.expectEqual(6, try (try memory.writeFile(io, 0, 6, file, 0)).get());
    try testing.expectEqual(6, try (try memory.readFile(io, 1, file, 0)).get());
    var buffer: [6]u8 = undefined;
    try testing.expectEqual(6, try (try memory.read(io, 1, &buffer)).get());
    try testing.expectEqualStrings("memory", &buffer);

    try (try file.truncate(io, len)).get();
    const mapped = try engine.reserve(len, 1, .files);
    try (try mapped.map(io, .{ .first = 0 }, file, 0)).get();
    try testing.expectError(error.InvalidInput, (try mapped.read(io, 0, &buffer)).get());
    try testing.expectEqual(6, try (try mapped.writeFile(io, 0, 6, file, len)).get());
    try (try mapped.unmap(io, .{ .first = 0 })).get();
    @memset(&buffer, 0);
    try testing.expectEqual(6, try (try file.read(io, &buffer, len)).get());
    try testing.expectEqualStrings("memory", &buffer);
    try file.close();

    try (try memory.decommit(io, .{ .first = 0, .count = 2 })).get();
    try testing.expectError(error.InvalidInput, (try memory.read(io, 0, &buffer)).get());
}

fn unhex(buffer: []u8, text: []const u8) ![]u8 {
    if (std.mem.eql(u8, text, "-")) return buffer[0..0];
    return std.fmt.hexToBytes(buffer, text);
}

fn algorithm(comptime T: type, name: []const u8) !T {
    var lower: [64]u8 = undefined;
    const prefix = if (T == charon.SealSuite) "hpke_".len else 0;
    return std.meta.stringToEnum(T, std.ascii.lowerString(&lower, name)[prefix..]) orelse error.NotListed;
}

const Function = enum { encrypt, decrypt, hash, mac, derive_key, sign, verify, exchange_key, seal, unseal, compress, decompress, checksum };

/// A checksum gives its bytes, the highest first. `len` is that of the known answer.
fn compute(engine: *Engine, function: Function, name: []const u8, number: u64, der: bool, parts: [6][]u8, len: usize, buffer: []u8) ![]u8 {
    const data, const secret, const nonce, const associated, const info, const signature = parts;
    const key: charon.Key = .{ .bytes = secret, .der = der };
    const context: charon.SealContext = .{ .info = info, .associated = associated };
    const out = buffer[0..len];
    return switch (function) {
        .encrypt => (try engine.encrypt(io, try algorithm(charon.Cipher, name), secret, nonce, data, associated, out)).get(),
        .decrypt => (try engine.decrypt(io, try algorithm(charon.Cipher, name), secret, nonce, data, associated, out)).get(),
        .hash => (try engine.hash(io, try algorithm(charon.Hash, name), data, out)).get(),
        .mac => (try engine.mac(io, try algorithm(charon.Mac, name), secret, data, out)).get(),
        .derive_key => (try engine.deriveKey(io, try algorithm(charon.KeyDerivation, name), secret, nonce, info, out)).get(),
        .sign => (try engine.sign(io, try algorithm(charon.SignatureScheme, name), key, data, buffer)).get(),
        .verify => {
            try (try engine.verify(io, try algorithm(charon.SignatureScheme, name), key, data, signature)).get();
            return buffer[0..0];
        },
        .exchange_key => (try engine.exchangeKey(io, try algorithm(charon.KeyExchange, name), secret, data, out)).get(),
        .seal => (try engine.seal(io, try algorithm(charon.SealSuite, name), secret, data, context, buffer)).get(),
        .unseal => (try engine.unseal(io, try algorithm(charon.SealSuite, name), secret, data, context, out)).get(),
        .compress => (try engine.compress(io, try algorithm(charon.Compression, name), data, @intCast(number), buffer)).get(),
        .decompress => (try engine.decompress(io, try algorithm(charon.Compression, name), data, out)).get(),
        .checksum => {
            const sum = try (try engine.checksum(io, try algorithm(charon.Checksum, name), data, number)).get();
            std.mem.writeInt(u64, buffer[0..8], sum, .big);
            return buffer[0..8];
        },
    };
}

test "computations give the results of other implementations" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var checked: usize = 0;
    var lines = std.mem.tokenizeAny(u8, @embedFile("vectors"), "\r\n");
    while (lines.next()) |line| {
        if (line[0] == '#') continue;
        checked += 1;
        errdefer std.debug.print("{s}\n", .{line[0..@min(line.len, 60)]});
        var words = std.mem.tokenizeScalar(u8, line, ' ');
        const function = std.meta.stringToEnum(Function, words.next().?) orelse return error.NotListed;
        const name = words.next().?;
        const der = std.mem.eql(u8, words.next().?, "1");
        const number = try std.fmt.parseInt(u64, words.next().?, 10);
        var room: [6][2048]u8 = undefined;
        var parts: [6][]u8 = undefined;
        for (&parts, &room) |*part, *place| part.* = try unhex(place, words.next().?);
        const wanted = words.next().?;
        var buffer: [2048]u8 = undefined;
        if (std.mem.eql(u8, wanted, "!")) {
            // The length of a digest or of the decompressed data.
            const len: usize = if (number == 0) buffer.len else @intCast(number);
            if (compute(&engine, function, name, number, der, parts, len, &buffer)) |_| return error.NoFailure else |err| {
                try testing.expect(err != error.NotListed);
            }
        } else if (std.mem.eql(u8, wanted, "?")) {
            const result = try compute(&engine, function, name, number, der, parts, 0, &buffer);
            try testing.expect(result.len > 0);
        } else {
            var answer: [2048]u8 = undefined;
            const expected = try unhex(&answer, wanted);
            const result = try compute(&engine, function, name, number, der, parts, expected.len, &buffer);
            try testing.expectEqualSlices(u8, expected, result);
        }
    }
    try testing.expect(checked > 100);
}

fn openNew(engine: *Engine, buffer: []u8, scratch: *testing.TmpDir) !charon.File {
    const path = try std.fmt.bufPrint(buffer, ".zig-cache/tmp/{s}/file", .{scratch.sub_path});
    const mode: charon.File.Mode = .{ .read = true, .write = true, .create = true };
    return (try engine.open(io, .of(path), mode)).get();
}

fn writeOften(file: charon.File, done: *std.atomic.Value(bool)) !void {
    while (!done.load(.acquire)) _ = try (try file.write(io, "new", 0)).get();
}

test "a change of a file ends a watch" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var buffer: [200]u8 = undefined;
    const file = try openNew(&engine, &buffer, &scratch);
    if (try engine.supports("WatchVnode")) {
        // The watch may start after some of the writes.
        var done: std.atomic.Value(bool) = .init(false);
        var writer = try io.concurrent(writeOften, .{ file, &done });
        const changes = try file.watch(io, .{ .write = true, .delete = true });
        done.store(true, .release);
        try writer.await(io);
        try testing.expectEqual(charon.Changes{ .write = true }, try changes.get());
    } else {
        try testing.expectError(error.Unsupported, (try file.watch(io, .{ .write = true })).get());
    }
    try file.close();
}

fn expectFailure(outcome: anytype) !void {
    if (outcome.get()) |_| return error.NoFailure else |_| {}
}

test "a file is no device" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var buffer: [200]u8 = undefined;
    const file = try openNew(&engine, &buffer, &scratch);
    try expectFailure(try file.configureSerial(io, .{ .baud = 9600 }));
    try expectFailure(try file.discardSerial(io, .{ .received = true, .unsent = true }));
    try expectFailure(try file.setExclusive(io, true));
    try expectFailure(try file.drainSerial(io));
    try expectFailure(try file.waitSerial(io, .{ .cts = true }));
    try expectFailure(try file.waitFence(io));
    try expectFailure(try file.i2cFunctions(io));
    try expectFailure(try file.selectI2c(io, 8));
    try expectFailure(try file.transferSmbus(io, .read_byte, 1, 0));
    const odd: charon.SerialSettings = .{ .baud = 9600, .data_bits = 4 };
    try testing.expectError(error.InvalidInput, (try file.configureSerial(io, odd)).get());
    try testing.expectError(error.InvalidInput, (try file.selectI2c(io, 128)).get());
    try testing.expectError(error.InvalidInput, (try file.transferSmbus(io, .send_byte, 0, 256)).get());
    try testing.expectError(error.InvalidInput, (try file.transferSmbus(io, .read_word, 1, 1)).get());
    try file.close();
}

// The library is built without `charon_hazmat`.
test "commands run by their numbers" {
    const get_flags = 3;
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var buffer: [200]u8 = undefined;
    const file = try openNew(&engine, &buffer, &scratch);
    if (@import("builtin").os.tag == .windows) {
        try testing.expectError(error.Unsupported, (try file.fcntl(io, get_flags, null)).get());
    } else {
        const flags = try (try file.fcntl(io, get_flags, null)).get();
        try testing.expectEqual(2, flags & 3);
        try testing.expectEqual(flags, try (try file.unsafeFcntl(io, get_flags, .none)).get());
        try testing.expectError(error.InvalidInput, (try file.fcntl(io, get_flags, 1)).get());
    }
    // F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
    const known: ?struct { command: i32, kind: usize, shared: u8 } = switch (@import("builtin").os.tag) {
        .linux => .{ .command = 5, .kind = 0, .shared = 0 },
        .macos => .{ .command = 7, .kind = 20, .shared = 1 },
        else => null,
    };
    if (known) |lock| {
        var record: [32]u8 = @splat(0);
        record[lock.kind] = lock.shared;
        _ = try (try file.unsafeFcntl(io, lock.command, .{ .read_write = &record })).get();
        try testing.expectEqual(2, record[lock.kind]);
    }
    var memory: [4]u8 = @splat(0);
    for ([_]charon.File.RawArgument{
        .none, .{ .integer = 1 }, .{ .read = "new" }, .{ .write = &memory }, .{ .read_write = &memory },
    }) |argument| {
        try testing.expectError(error.Unsupported, (try file.unsafeIoctl(io, 0, argument)).get());
    }
    const payload: [16]u8 = @splat(0);
    try testing.expectError(error.Unsupported, (try file.unsafeUringCommand(io, 0, &payload, &memory)).get());
    try testing.expectError(error.InvalidInput, (try file.unsafeUringCommand(io, 0, payload[1..], &.{})).get());
    try file.close();
}

test "a terminal is configured" {
    // Other systems refuse the controlling end.
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var engine: Engine = undefined;
    try engine.init(io, .{ .quirks = .{ .pool_may_wait = true } });
    defer engine.deinit(io);
    const file = try (try engine.open(io, .of("/dev/ptmx"), .{ .read = true, .write = true })).get();
    try (try file.configureSerial(io, .{ .baud = 19200, .stop_bits = 2, .flow = .software })).get();
    try (try file.discardSerial(io, .{ .received = true, .unsent = true })).get();
    try (try file.setExclusive(io, true)).get();
    try (try file.setExclusive(io, false)).get();
    try (try file.drainSerial(io)).get();
    try file.close();
}

test "a wake ends a wait" {
    var engine: Engine = undefined;
    try engine.init(io, .{ .quirks = .{ .pool_may_wait = true } });
    defer engine.deinit(io);
    const word: charon.Word = try .init(7);
    defer word.deinit();
    try testing.expectEqual(7, word.add(1));
    try testing.expectEqual(8, word.load());
    try testing.expectError(error.WouldBlock, (try engine.waitWord(io, word, 7)).get());
    var wait = try io.concurrent(Engine.waitWord, .{ &engine, io, word, 8 });
    // The wait begins at some time.
    while (try (try engine.wakeWord(io, word, 5)).get() == 0) {}
    try (try wait.await(io)).get();
    word.store(9);
    try testing.expectEqual(9, word.load());
}

test "other systems have no named pipes" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    try testing.expectError(error.Unsupported, engine.pipeServer("\\\\.\\pipe\\charon-zig", .{ .read = true }));
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var buffer: [200]u8 = undefined;
    const file = try openNew(&engine, &buffer, &scratch);
    try testing.expectError(error.Unsupported, (try file.connectPipe(io)).get());
    try testing.expectError(error.Unsupported, (try file.disconnectPipe(io)).get());
    try file.close();
}

fn length(file: charon.File) !usize {
    var buffer: [10]u8 = undefined;
    return (try file.read(io, &buffer, 0)).get();
}

test "a chain runs in order" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var path: [200]u8 = undefined;
    const file = try openNew(&engine, &path, &scratch);
    var buffer: [10]u8 = undefined;
    const first, const later, const synced, const read = try engine.chain(io, .{
        .{ charon.File.write, .{ file, io, "first", 0 } },
        .{ charon.File.write, .{ file, io, "later", 0 } },
        .{ charon.File.sync, .{ file, io } },
        .{ charon.File.read, .{ file, io, &buffer, 0 } },
    });
    try testing.expectEqual(5, try first.get());
    try testing.expectEqual(5, try later.get());
    try synced.get();
    try testing.expectEqualStrings("later", buffer[0..try read.get()]);
    try file.close();
}

test "a failed or refused step ends the others of its chain" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var path: [200]u8 = undefined;
    const file = try openNew(&engine, &path, &scratch);
    const pipe = try (try engine.pipe(io)).get();
    // A pipe has no size.
    const kept, const failed, const lost = try engine.chain(io, .{
        .{ charon.File.write, .{ file, io, "kept", 0 } },
        .{ charon.File.truncate, .{ pipe.writer, io, 1 } },
        .{ charon.File.write, .{ file, io, "too long", 0 } },
    });
    try testing.expectEqual(4, try kept.get());
    try testing.expect(failed.failed.kind != .canceled);
    try testing.expectError(error.Canceled, lost.get());
    try testing.expectEqual(4, try length(file));

    const before, const refused, const after = try engine.chain(io, .{
        .{ charon.File.write, .{ file, io, "too long", 0 } },
        .{ Engine.pipe, .{ &engine, io } },
        .{ charon.File.write, .{ file, io, "too long", 0 } },
    });
    try testing.expectError(error.Unsupported, before.get());
    try testing.expectError(error.Unsupported, refused.get());
    try testing.expectError(error.Unsupported, after.get());
    try testing.expectEqual(4, try length(file));
    try pipe.reader.close();
    try pipe.writer.close();
    try file.close();
}

fn chainOfSleep(engine: *Engine, file: charon.File) !void {
    _ = try engine.chain(io, .{
        .{ Engine.sleep, .{ engine, io, hour } },
        .{ charon.File.write, .{ file, io, "no", 0 } },
    });
}

test "canceling a task cancels its chain" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    var path: [200]u8 = undefined;
    const file = try openNew(&engine, &path, &scratch);
    for (0..50) |turn| {
        var task = try io.concurrent(chainOfSleep, .{ &engine, file });
        // Before, during and after the submission.
        if (turn % 2 == 0) try std.Thread.yield();
        if (turn % 10 == 0) try io.sleep(.fromMilliseconds(1), .awake);
        try testing.expectError(error.Canceled, task.cancel(io));
    }
    try testing.expectEqual(0, try length(file));
    try file.close();
}

test "a deadline bounds one operation" {
    var engine: Engine = undefined;
    try engine.init(io, .{});
    defer engine.deinit(io);
    const bounded = try engine.supports("LinkTimeout");
    const sleep, const deadline = try engine.chain(io, .{
        .{ Engine.sleep, .{ &engine, io, hour } },
        .{ Engine.deadline, .{ &engine, io, Io.Duration.fromMilliseconds(5) } },
    });
    try testing.expectError(if (bounded) error.Canceled else error.Unsupported, sleep.get());
    if (bounded) try deadline.get() else try testing.expectError(error.Unsupported, deadline.get());
}
