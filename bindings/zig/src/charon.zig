//! Completion-based system calls. This binding is provisional.
//!
//! Each call waits for its operation through `std.Io`. Run calls at once with `Io.concurrent`.
//! Canceling the task cancels the operation, and the call returns once that has ended. It returns
//! `error.Canceled` if the operation did nothing. Otherwise it returns what happened, and the next
//! cancelation point of the task returns `error.Canceled`.

const std = @import("std");
const Io = std.Io;
const failure = @import("failure.zig");
const native_api = @import("native.zig");
const Completion = native_api.Completion;
const Native = native_api.Native;

pub const Effect = failure.Effect;
pub const Error = failure.Error;
pub const Failure = failure.Failure;
pub const Kind = failure.Kind;
pub const Outcome = failure.Outcome;

/// One call that waits. It lives in the frame of that call.
const Waiting = struct {
    node: std.DoublyLinkedList.Node = .{},
    /// Whether the engine has it in `waiting`. Whoever takes it out sets `ended`.
    listed: bool = true,
    /// Null if the engine ended without it.
    completion: ?Completion = null,
    ended: Io.Event = .unset,
};

/// An engine on a thread of its own. It must not move after `init`. The fields are private.
pub const Engine = struct {
    native: Native,
    mutex: Io.Mutex,
    waiting: std.DoublyLinkedList,
    delivery: Io.Future(void),

    pub const Config = struct {
        /// The most operations that run at once, and the most open files.
        capacity: u32 = 256,
        /// The number of threads for calls that block.
        workers: u32 = 4,
    };

    /// Starts the engine, and a task of `io` that blocks its thread until `deinit`.
    pub fn init(engine: *Engine, io: Io, config: Config) (Error || Io.ConcurrentError)!void {
        engine.* = .{
            .native = try Native.init(config.capacity, config.workers).get(),
            .mutex = .init,
            .waiting = .{},
            .delivery = undefined,
        };
        errdefer engine.native.free();
        engine.delivery = try io.concurrent(deliver, .{ engine, io });
    }

    /// Cancels what runs, waits for that, and closes the files. The calls that wait return, but
    /// the caller must make sure that they have returned before the memory of the engine ends.
    pub fn deinit(engine: *Engine, io: Io) void {
        // It fails only if the engine has ended.
        _ = engine.native.shutdown();
        _ = engine.delivery.await(io);
        engine.native.free();
        engine.* = undefined;
    }

    fn deliver(engine: *Engine, io: Io) void {
        while (engine.native.wait()) |completion| {
            const waiting = native_api.fromTag(Waiting, &completion);
            waiting.completion = completion;
            std.debug.assert(engine.take(io, waiting));
            waiting.ended.set(io);
        }
        // Nothing is left here, unless the engine broke.
        while (true) {
            engine.mutex.lockUncancelable(io);
            const node = engine.waiting.popFirst();
            const waiting: ?*Waiting = if (node) |first| @fieldParentPtr("node", first) else null;
            if (waiting) |left| left.listed = false;
            engine.mutex.unlock(io);
            (waiting orelse return).ended.set(io);
        }
    }

    /// Takes a call out of the list. False if another task did.
    fn take(engine: *Engine, io: Io, waiting: *Waiting) bool {
        engine.mutex.lockUncancelable(io);
        defer engine.mutex.unlock(io);
        if (!waiting.listed) return false;
        waiting.listed = false;
        engine.waiting.remove(&waiting.node);
        return true;
    }

    /// Runs one operation. `start` gets the arguments and then the tag. The caller releases the
    /// completion.
    fn run(engine: *Engine, io: Io, start: anytype, args: anytype) Io.Cancelable!Outcome(Completion) {
        try io.checkCancel();
        var waiting: Waiting = .{};
        {
            engine.mutex.lockUncancelable(io);
            defer engine.mutex.unlock(io);
            engine.waiting.append(&waiting.node);
        }
        const operation = switch (@call(.auto, start, args ++ .{native_api.tagOf(&waiting)})) {
            .completed => |operation| operation,
            .failed => |refused| {
                if (!engine.take(io, &waiting)) waiting.ended.waitUncancelable(io);
                return .{ .failed = refused };
            },
        };
        var canceled = false;
        waiting.ended.wait(io) catch {
            canceled = true;
            // It fails if the operation has ended: its completion is on its way.
            _ = engine.native.cancel(operation);
            waiting.ended.waitUncancelable(io);
        };
        var completion = waiting.completion orelse
            return .{ .failed = .{ .kind = .closed, .effect = .uncertain } };
        const why = native_api.why(&completion);
        if (canceled) {
            if (why != null and why.?.effect == .none) {
                native_api.release(&completion);
                return error.Canceled;
            }
            io.recancel();
        }
        if (why) |failed| {
            native_api.release(&completion);
            return .{ .failed = failed };
        }
        return .{ .completed = completion };
    }

    /// Whether the engine can run an operation of charon, such as "Read".
    pub fn supports(engine: *Engine, operation: []const u8) Error!bool {
        return engine.native.supports(operation).get();
    }

    /// Returns after `duration`. A negative one is zero.
    pub fn sleep(engine: *Engine, io: Io, duration: Io.Duration) Io.Cancelable!Outcome(void) {
        // One less than the largest number, which means no limit.
        const most = std.math.maxInt(u64) - 1;
        const nanoseconds: u64 = @intCast(std.math.clamp(duration.toNanoseconds(), 0, most));
        switch (try engine.run(io, Native.sleep, .{ engine.native, nanoseconds })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                native_api.release(&completion);
                return .{ .completed = {} };
            },
        }
    }

    /// Opens a file. The calling thread waits for the system to do so.
    pub fn open(engine: *Engine, path: []const u8, mode: File.Mode) Outcome(File) {
        return switch (engine.native.open(path, @as(u5, @bitCast(mode)))) {
            .failed => |failed| .{ .failed = failed },
            .completed => |number| .{ .completed = .{ .engine = engine, .number = number } },
        };
    }
};

/// An open file. `Engine.deinit` closes it at the latest. The fields are private.
pub const File = struct {
    engine: *Engine,
    number: u64,

    pub const Mode = packed struct(u5) {
        read: bool = false,
        write: bool = false,
        /// Create the file if it does not exist. Needs `write`.
        create: bool = false,
        /// Empty the file. Needs `write`.
        truncate: bool = false,
        /// Fail if the file exists. Needs `create`.
        exclusive: bool = false,
    };

    /// `error.Busy` means that an operation still uses the file.
    pub fn close(file: File) Error!void {
        if (file.engine.native.close(file.number)) |failed| return failed.kind.err();
    }

    /// Reads into the start of `buffer`, and returns the number of bytes. 0 is the end of the file.
    ///
    /// Without an offset this uses the file's own position, which Windows refuses for a file that
    /// has offsets.
    pub fn read(file: File, io: Io, buffer: []u8, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const at = position(offset) orelse return .{ .failed = .{ .kind = .invalid_input } };
        const native = file.engine.native;
        switch (try file.engine.run(io, Native.read, .{ native, file.number, at, buffer.len })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                const data = native_api.bytes(&completion);
                @memcpy(buffer[0..data.len], data);
                return .{ .completed = data.len };
            },
        }
    }

    /// Writes a copy of `data`, and returns the number of bytes written, maybe fewer.
    pub fn write(file: File, io: Io, data: []const u8, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const at = position(offset) orelse return .{ .failed = .{ .kind = .invalid_input } };
        const native = file.engine.native;
        switch (try file.engine.run(io, Native.write, .{ native, file.number, at, data })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = completion.transferred };
            },
        }
    }

    fn position(offset: ?u64) ?u64 {
        const at = offset orelse return native_api.current_position;
        return if (at == native_api.current_position) null else at;
    }
};

test {
    _ = native_api;
    _ = @import("tests.zig");
}
