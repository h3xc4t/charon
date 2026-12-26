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

/// One call that waits, in the frame of that call, or a stream.
const Waiting = struct {
    node: std.DoublyLinkedList.Node = .{},
    /// Whether the engine has it in `waiting`. Whoever takes it out sets `ended`.
    listed: bool = true,
    /// Null if the engine ended without it.
    completion: ?Completion = null,
    /// Why its chain did not start.
    refused: ?Failure = null,
    ended: Io.Event = .unset,
    items: ?*Items = null,
};

/// One operation of a chain. `Engine.chain` keeps it until its function has returned.
const Step = struct {
    chain: *Chain,
    /// What the function gets instead of its engine: it submits to the chain.
    engine: Engine,
    /// Whether the function has started an operation.
    claimed: bool = false,
    /// Set once the operation is collected, or the function has returned.
    recorded: Io.Event = .unset,
    returned: Io.Event = .unset,
    waiting: ?*Waiting = null,
    /// The fields below are under the mutex of the chain.
    operation: ?u64 = null,
    canceled: bool = false,

    fn call(comptime function: anytype, args: anytype, step: *Step, io: Io, result: anytype) void {
        defer step.returned.set(io);
        defer step.recorded.set(io);
        result.* = @call(.auto, function, args);
    }

    fn cancel(step: *Step, io: Io) void {
        step.chain.mutex.lockUncancelable(io);
        defer step.chain.mutex.unlock(io);
        step.canceled = true;
        // It fails if the operation has ended: its completion is on its way.
        if (step.operation) |operation| _ = step.chain.engine.native.cancel(operation);
    }
};

const Chain = struct {
    engine: *Engine,
    mutex: Io.Mutex = .init,

    /// Starts what the steps collected, or ends all of it.
    fn submit(chain: *Chain, io: Io, native: Native, steps: []Step, operations: []u64) void {
        const refused: Failure = why: {
            for (steps) |*step| if (step.waiting == null) break :why .{ .kind = .canceled };
            chain.mutex.lockUncancelable(io);
            defer chain.mutex.unlock(io);
            if (chain.engine.native.submit(native, operations)) |failed| break :why failed;
            for (steps, operations) |*step, operation| {
                step.operation = operation;
                if (step.canceled) _ = chain.engine.native.cancel(operation);
            }
            return;
        };
        for (steps) |*step| {
            const waiting = step.waiting orelse continue;
            // Else the engine broke, and has ended it.
            if (!chain.engine.take(io, waiting)) continue;
            waiting.refused = refused;
            waiting.ended.set(io);
        }
    }
};

/// The same value, but every engine in it is that of the step.
fn rebound(value: anytype, step: *Step) @TypeOf(value) {
    const T = @TypeOf(value);
    if (T == *Engine) return if (value == step.chain.engine) &step.engine else value;
    if (T == File or T == Memory or T == Socket or T == Path or T == File.Pipe) {
        var copy = value;
        inline for (@typeInfo(T).@"struct".field_names) |name|
            @field(copy, name) = rebound(@field(value, name), step);
        return copy;
    }
    if (T == ?File) return if (value) |file| rebound(file, step) else null;
    return value;
}

/// The tuple of what the functions of the steps give, without `error.Canceled`.
fn Results(comptime Steps: type) type {
    const names = @typeInfo(Steps).@"struct".field_names;
    var types: [names.len]type = undefined;
    for (&types, @typeInfo(Steps).@"struct".field_types) |*result, StepType| {
        const Function = @typeInfo(StepType).@"struct".field_types[0];
        const Return = @typeInfo(Function).@"fn".return_type.?;
        result.* = @typeInfo(Return).error_union.payload;
    }
    return @Tuple(&types);
}

/// An engine on a thread of its own. It must not move after `init`. The fields are private.
pub const Engine = struct {
    native: Native,
    mutex: Io.Mutex,
    waiting: std.DoublyLinkedList,
    step: ?*Step = null,
    delivery: Io.Future(void),

    /// What an engine may do that it refuses by default. docs/quirks.md of charon explains each.
    pub const Quirks = packed struct(u24) {
        /// Linux: closing the engine waits at most the release grace for zero-copy sends, then
        /// leaks their buffers.
        leak_unreleased_zero_copy: bool = false,
        /// macOS: a wait for a signal can hold the thread of the engine if other code takes the
        /// signal.
        signal_wait_may_block: bool = false,
        /// Windows: a wait for the end of the console only reports it. The process still ends.
        console_end_notify_only: bool = false,
        /// Windows: a wait for Ctrl-C may never end if the console or a parent has disabled it.
        console_interrupt_may_never_come: bool = false,
        /// A name lookup can hold a worker without a limit.
        dns_may_block: bool = false,
        /// A commit of memory may succeed although there is no memory behind it.
        lazy_commit: bool = false,
        /// A failed map or unmap of a file can lose a part of the reservation.
        map_may_lose_granules: bool = false,
        /// FreeBSD: allow opens that create or truncate. One can do so and then fail at the limit
        /// of open files.
        open_may_modify_at_fd_limit: bool = false,
        /// FreeBSD: allow reserving space for a file. That can take space and then fail at the size
        /// limit.
        reserve_may_allocate_at_size_limit: bool = false,
        /// A raw control can hold a worker without a limit.
        raw_control_may_block: bool = false,
        /// A connect to a Unix socket may look up its path on the thread of the engine.
        unix_path_connect_may_block: bool = false,
        /// A process started at the wrong time can inherit received descriptors.
        recv_handles_late_cloexec: bool = false,
        /// Windows: a failed transfer of a socket can leave a copy in the receiver until that ends.
        windows_socket_transfer_may_leak: bool = false,
        /// BSD, macOS, illumos and Redox: a failed decommit of memory can lose a part of the
        /// reservation.
        decommit_may_lose_granules: bool = false,
        /// Linux: take the largest ring of the system if more entries are asked for.
        clamp_ring_entries: bool = false,
        /// Copy the data of a zero-copy send where the system cannot do without.
        copy_zero_copy_send: bool = false,
        /// Linux: copy through memory between file systems that cannot copy themselves.
        copy_across_filesystems: bool = false,
        /// Operations that wait for others may hold a worker without a limit.
        pool_may_wait: bool = false,
        /// Advice about memory may also reach what shares its first and last page.
        mem_advise_rounds_out: bool = false,
        /// Windows: discarded memory may keep its old bytes instead of reading as zeros.
        windows_discard_may_keep_bytes: bool = false,
        /// Windows: populating memory is only a hint.
        windows_populate_may_fault_later: bool = false,
        /// illumos and Solaris: allow watching files, which reports no truncation.
        watch_misses_truncation: bool = false,
        /// Windows: allow the backend that also runs procedure calls queued to the thread of the
        /// engine.
        alertable_waits: bool = false,
        /// Allow offload. A function can hold a worker for ever, and freeing the engine waits for
        /// it.
        offload_may_block: bool = false,
    };

    /// What an engine may use of what the system has. All of them if none is set.
    pub const Backends = packed struct(u18) {
        /// What never blocks runs at once on the thread of the engine.
        @"inline": bool = false,
        /// Linux io_uring.
        linux_io_uring: bool = false,
        /// Linux epoll.
        linux_epoll: bool = false,
        /// Linux native AIO.
        linux_libaio: bool = false,
        /// Windows IoRing.
        win_ioring: bool = false,
        /// Windows registered I/O.
        win_rio: bool = false,
        /// Windows I/O completion ports.
        win_iocp: bool = false,
        /// Windows alertable I/O. Needs the quirk ALERTABLE_WAITS.
        win_apc: bool = false,
        /// macOS kqueue.
        darwin_kqueue: bool = false,
        /// macOS kernel AIO.
        darwin_posix_aio: bool = false,
        /// BSD kqueue.
        bsd_kqueue: bool = false,
        /// FreeBSD kernel AIO.
        bsd_kernel_aio: bool = false,
        /// illumos and Solaris event ports.
        solaris_event_ports: bool = false,
        /// illumos and Solaris /dev/poll.
        solaris_devpoll: bool = false,
        /// Redox events.
        redox_event: bool = false,
        /// poll and ppoll.
        posix_poll: bool = false,
        /// Parallel work on the processors, in builds that have it.
        cpu_bound: bool = false,
        /// Threads for calls that block.
        blocking_pool: bool = false,
    };

    pub const Config = struct {
        /// The most operations that run at once, and the most open files.
        capacity: u32 = 256,
        /// The number of threads for calls that block.
        workers: u32 = 4,
        quirks: Quirks = .{},
        backends: Backends = .{},
        /// The submission entries of Linux io_uring.
        ring_entries: u32 = 256,
        /// The number of threads that the engine may add under load.
        elastic_workers: u32 = 0,
        /// How long such a thread waits for work before it ends. 0 takes the default.
        elastic_idle_ms: u32 = 10_000,
        /// The longest wait at the end under `leak_unreleased_zero_copy`. 0 takes the default.
        release_grace_ms: u32 = 5_000,
        /// The buffers for `Socket.receiveStream` and `File.readStream`, a power of two up to 32768.
        /// With 0 the engine has no such streams.
        stream_buffers: u32 = 0,
        /// The size of each. 0 takes the default.
        stream_buffer_size: u32 = 4096,
    };

    /// Starts the engine, and a task of `io` that blocks its thread until `deinit`.
    pub fn init(engine: *Engine, io: Io, config: Config) (Error || Io.ConcurrentError)!void {
        engine.* = .{
            .native = try Native.init(.{
                .size = 0,
                .capacity = config.capacity,
                .workers = config.workers,
                .quirks = @as(u24, @bitCast(config.quirks)),
                .backends = @as(u18, @bitCast(config.backends)),
                .ring_entries = config.ring_entries,
                .elastic_workers = config.elastic_workers,
                .elastic_idle_ms = config.elastic_idle_ms,
                .release_grace_ms = config.release_grace_ms,
                .stream_buffers = config.stream_buffers,
                .stream_buffer_size = config.stream_buffer_size,
            }).get(),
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
            if (waiting.items) |items| {
                items.give(io, completion);
                if (completion.more != 0) continue;
            } else {
                waiting.completion = completion;
            }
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
            const left = waiting orelse return;
            if (left.items) |items| items.end(io, .{ .kind = .closed, .effect = .uncertain });
            left.ended.set(io);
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
    fn run(called: *Engine, io: Io, start: anytype, args: anytype) Io.Cancelable!Outcome(Completion) {
        const engine = if (called.step) |step| step.chain.engine else called;
        if (called.step) |step| {
            if (step.claimed) return .{ .failed = .{ .kind = .invalid_input } };
            step.claimed = true;
        }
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
        if (called.step) |step| {
            step.waiting = &waiting;
            step.recorded.set(io);
        }
        var canceled = false;
        waiting.ended.wait(io) catch {
            canceled = true;
            // It fails if the operation has ended: its completion is on its way.
            if (called.step) |step| step.cancel(io) else _ = engine.native.cancel(operation);
            waiting.ended.waitUncancelable(io);
        };
        var completion = waiting.completion orelse {
            if (canceled) io.recancel();
            return .{ .failed = waiting.refused orelse .{ .kind = .closed, .effect = .uncertain } };
        };
        const why = native_api.why(&completion);
        if (canceled) {
            if (why != null and why.?.effect == .none) {
                engine.native.abandon(&completion);
                return error.Canceled;
            }
            io.recancel();
        }
        if (why) |failed| {
            engine.native.abandon(&completion);
            return .{ .failed = failed };
        }
        return .{ .completed = completion };
    }

    /// Runs operations one after another. Each step is a function of this module that runs one
    /// operation, and its arguments:
    ///
    ///     const written, const synced = try engine.chain(io, .{
    ///         .{ File.write, .{ file, io, "text", 0 } },
    ///         .{ File.sync, .{ file, io } },
    ///     });
    ///
    /// Each starts once the one before it has completed in full. If one fails, is canceled or moves
    /// less than asked, the later ones fail with the kind `canceled` and have no effect. If the
    /// engine refuses one, nothing starts. The result has what each function gives.
    ///
    /// A chain has up to 64 operations on open files, sockets, devices, memory and words, or on
    /// paths. What opens, closes or passes a file cannot be in it, nor streams, processes and
    /// computing. Each step occupies a task of `io` until it has ended.
    pub fn chain(
        engine: *Engine,
        io: Io,
        steps: anytype,
    ) (Error || Io.ConcurrentError || Io.Cancelable)!Results(@TypeOf(steps)) {
        try io.checkCancel();
        const native = try Native.initChain().get();
        defer native.free();
        var shared: Chain = .{ .engine = engine };
        var states: [steps.len]Step = undefined;
        for (&states) |*state| state.* = .{
            .chain = &shared,
            .engine = .{
                .native = native,
                .mutex = .init,
                .waiting = .{},
                .delivery = undefined,
                .step = state,
            },
        };
        var results: Results(@TypeOf(steps)) = undefined;
        var returned: @Tuple(&returns: {
            var types: [steps.len]type = undefined;
            for (&types, @typeInfo(@TypeOf(results)).@"struct".field_types) |*T, Payload|
                T.* = Io.Cancelable!Payload;
            break :returns types;
        }) = undefined;
        // No `Io.Group`: that of Zig 0.17.1 can lose the cancelation of who awaits it.
        var tasks: [steps.len]?Io.Future(void) = @splat(null);
        var spawned: Io.ConcurrentError!void = {};
        var refused = false;
        inline for (steps, 0..) |step, index| {
            const state = &states[index];
            returned[index] = .{ .failed = .{ .kind = .canceled } };
            if (!refused) {
                var args: std.meta.ArgsTuple(@TypeOf(step[0])) = step[1];
                inline for (&args) |*arg| arg.* = rebound(arg.*, state);
                const Args = @TypeOf(args);
                const Task = struct {
                    fn run(given: Args, of: *Step, on: Io, result: *@TypeOf(returned[index])) void {
                        Step.call(step[0], given, of, on, result);
                    }
                };
                if (io.concurrent(Task.run, .{ args, state, io, &returned[index] })) |task| {
                    tasks[index] = task;
                    state.recorded.waitUncancelable(io);
                } else |failed| spawned = failed;
                refused = state.waiting == null;
            }
        }
        var operations: [steps.len]u64 = undefined;
        shared.submit(io, native, &states, &operations);
        var canceled = false;
        for (&tasks, &states) |*place, *state| {
            const task = if (place.*) |*task| task else continue;
            if (!canceled) state.returned.wait(io) catch {
                canceled = true;
            };
            if (canceled) task.cancel(io) else task.await(io);
        }
        try spawned;
        inline for (&results, returned) |*result, given| result.* = try given;
        if (canceled) io.recancel();
        return results;
    }

    /// Cancels the operation before it in a chain of two, unless that ends within the time. This one
    /// completes if the time ran out, and fails with the kind `canceled` if not.
    ///
    /// Only io_uring can do this, and not for each operation: `File.sync` is one that it refuses.
    pub fn deadline(engine: *Engine, io: Io, duration: Io.Duration) Io.Cancelable!Outcome(void) {
        return engine.do(io, "deadline", .{nanosecondsOf(duration)});
    }

    // One less than the largest number, which means no limit.
    fn nanosecondsOf(duration: Io.Duration) u64 {
        return @intCast(std.math.clamp(duration.toNanoseconds(), 0, std.math.maxInt(u64) - 1));
    }

    /// Whether the engine can run an operation of charon, such as "Read".
    pub fn supports(engine: *Engine, operation: []const u8) Error!bool {
        return engine.native.supports(operation).get();
    }

    /// Returns after `duration`. A negative one is zero.
    pub fn sleep(engine: *Engine, io: Io, duration: Io.Duration) Io.Cancelable!Outcome(void) {
        switch (try engine.run(io, Native.sleep, .{ engine.native, nanosecondsOf(duration) })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                native_api.release(&completion);
                return .{ .completed = {} };
            },
        }
    }

    /// Runs an operation that gives nothing.
    fn do(engine: *Engine, io: Io, comptime name: []const u8, args: anytype) Io.Cancelable!Outcome(void) {
        switch (try engine.run(io, Native.start, .{ engine.native, name, args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                native_api.release(&completion);
                return .{ .completed = {} };
            },
        }
    }

    /// Runs an operation that gives a number.
    fn ask(engine: *Engine, io: Io, comptime name: []const u8, args: anytype) Io.Cancelable!Outcome(u64) {
        switch (try engine.run(io, Native.start, .{ engine.native, name, args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = completion.value };
            },
        }
    }

    /// The library copies the input before it returns, and wipes its copies of keys, input and results of
    /// cryptography.
    fn compute(engine: *Engine, io: Io, comptime name: []const u8, algorithm: anytype, input: native_api.Input) Io.Cancelable!Outcome(Completion) {
        const raw = input.raw(@backingInt(algorithm));
        const pointer: *const @TypeOf(raw) = &raw;
        return engine.run(io, Native.start, .{ engine.native, name, .{pointer} });
    }

    /// Copies what `compute` gave to the start of `out`. It fails if that is too short.
    fn copyResult(ended: Outcome(Completion), out: []u8) Outcome([]u8) {
        switch (ended) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |done| {
                var completion = done;
                defer native_api.release(&completion);
                const data = native_api.bytes(&completion);
                if (data.len > out.len) return .{ .failed = .{ .kind = .invalid_input } };
                @memcpy(out[0..data.len], data);
                return .{ .completed = out[0..data.len] };
            },
        }
    }

    /// Encrypts `data` to the start of `out`, which needs 16 bytes more. Never use a nonce twice
    /// with one key. It has 12 bytes, and 24 for `xchacha20_poly1305`. The associated bytes, at
    /// most 64, are only protected.
    pub fn encrypt(engine: *Engine, io: Io, cipher: Cipher, key: []const u8, nonce: []const u8, data: []const u8, associated: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "encrypt", cipher, .{ .key = key, .nonce = nonce, .data = data, .associated = associated }), out);
    }

    /// Decrypts what `encrypt` gave to the start of `out`. If anything was changed, it fails with
    /// `invalid_data`.
    pub fn decrypt(engine: *Engine, io: Io, cipher: Cipher, key: []const u8, nonce: []const u8, data: []const u8, associated: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "decrypt", cipher, .{ .key = key, .nonce = nonce, .data = data, .associated = associated }), out);
    }

    /// Computes a digest. Hashes that have a choice, `blake3_xof`, `shake128` and `shake256`, fill
    /// `out`, which then has 1 to 64 bytes.
    pub fn hash(engine: *Engine, io: Io, function: Hash, data: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "hash", function, .{ .number = out.len, .data = data }), out);
    }

    /// Computes a tag. Compare tags with `std.crypto.timing_safe.eql`.
    pub fn mac(engine: *Engine, io: Io, function: Mac, key: []const u8, data: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "mac", function, .{ .key = key, .data = data }), out);
    }

    /// Derives a key that fills `out`, at most 1024 bytes. The salt has at most 64 bytes and `info`
    /// 128.
    pub fn deriveKey(engine: *Engine, io: Io, function: KeyDerivation, key: []const u8, salt: []const u8, info: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "derive_key", function, .{ .number = out.len, .key = key, .nonce = salt, .info = info }), out);
    }

    /// Signs `data` with a secret key. ECDSA signatures are in DER. 1024 bytes are enough for each
    /// signature.
    pub fn sign(engine: *Engine, io: Io, scheme: SignatureScheme, key: Key, data: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "sign", scheme, .{ .key = key.bytes, .der = key.der, .data = data }), out);
    }

    /// Agrees on a secret from the own secret key and the public key of the other side. Derive keys
    /// from it. For `ml_kem_768`, `peer` is what the other side encapsulated.
    pub fn exchangeKey(engine: *Engine, io: Io, exchange: KeyExchange, secret: []const u8, peer: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "exchange_key", exchange, .{ .key = secret, .data = peer }), out);
    }

    /// Encrypts `data` for the owner of a public key.
    pub fn seal(engine: *Engine, io: Io, suite: SealSuite, public_key: []const u8, data: []const u8, context: SealContext, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "seal", suite, .{ .key = public_key, .data = data, .info = context.info, .associated = context.associated }), out);
    }

    /// Decrypts what `seal` gave. If anything was changed, it fails.
    pub fn unseal(engine: *Engine, io: Io, suite: SealSuite, secret_key: []const u8, data: []const u8, context: SealContext, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "unseal", suite, .{ .key = secret_key, .data = data, .info = context.info, .associated = context.associated }), out);
    }

    /// Compresses `data`. The level 0 is the usual one.
    pub fn compress(engine: *Engine, io: Io, format: Compression, data: []const u8, level: u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "compress", format, .{ .number = level, .data = data }), out);
    }

    /// Decompresses `data`. It fails if the result is longer than `out`.
    pub fn decompress(engine: *Engine, io: Io, format: Compression, data: []const u8, out: []u8) Io.Cancelable!Outcome([]u8) {
        return copyResult(try engine.compute(io, "decompress", format, .{ .number = @min(out.len, 64 << 20), .data = data }), out);
    }

    /// Verifies a signature with a public key. It fails if the signature is wrong.
    pub fn verify(engine: *Engine, io: Io, scheme: SignatureScheme, key: Key, data: []const u8, signature: []const u8) Io.Cancelable!Outcome(void) {
        const input: native_api.Input = .{ .key = key.bytes, .der = key.der, .data = data, .signature = signature };
        return switch (copyResult(try engine.compute(io, "verify", scheme, input), &.{})) {
            .failed => |failed| .{ .failed = failed },
            .completed => .{ .completed = {} },
        };
    }

    /// Computes a checksum. It protects from accidents, not from attackers. The seed is for `xxhash64`
    /// and `xxh3_64`.
    pub fn checksum(engine: *Engine, io: Io, function: Checksum, data: []const u8, seed: u64) Io.Cancelable!Outcome(u64) {
        switch (try engine.compute(io, "checksum", function, .{ .number = seed, .data = data })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = completion.value };
            },
        }
    }

    /// Waits until `wakeWord` wakes the operation. Load the word again afterwards. It fails with
    /// `WouldBlock` if the word is not `expected`, so a change just before is not missed.
    ///
    /// Without io_uring this needs the quirk `pool_may_wait`. Then each wait occupies a worker, a
    /// cancellation cannot end it once it runs, and `deinit` waits until it is woken.
    pub fn waitWord(engine: *Engine, io: Io, word: Word, expected: u32) Io.Cancelable!Outcome(void) {
        return engine.do(io, "word_wait", .{ word.native.raw, expected });
    }

    /// Wakes up to `most` waits for the word, the oldest first, and returns how many it woke.
    pub fn wakeWord(engine: *Engine, io: Io, word: Word, most: u32) Io.Cancelable!Outcome(u32) {
        return switch (try engine.ask(io, "word_wake", .{ word.native.raw, most })) {
            .failed => |failed| .{ .failed = failed },
            .completed => |woken| .{ .completed = @truncate(woken) },
        };
    }

    /// Creates a server end of a named pipe, whose name starts with `\\.\pipe\`. The mode has `read`,
    /// `write` or both, and `exclusive` to fail if the pipe exists. Each server end serves one client
    /// at a time: `File.connectPipe` waits for one, and `File.disconnectPipe` ends it. Clients of other
    /// computers are refused, but every user of this one can read. Windows only.
    pub fn pipeServer(engine: *Engine, name: []const u8, mode: File.Mode) Error!File {
        const number = try engine.native.pipeServer(name, @as(u13, @bitCast(mode))).get();
        return .{ .engine = engine, .number = number };
    }

    /// Reserves address space for `count` granules of `granule` bytes. It takes no memory yet.
    /// `granule` is a power of two and at least a page of the system; on Windows at least 65536 for
    /// files. An engine has at most 16 reservations.
    pub fn reserve(engine: *Engine, granule: usize, count: u32, backing: Memory.Backing) Error!Memory {
        const number = try engine.native.reserve(granule, count, @backingInt(backing)).get();
        return .{ .engine = engine, .number = number };
    }

    /// Opens a file. A canceled call closes the file if it was open by then.
    pub fn open(engine: *Engine, io: Io, path: Path, mode: File.Mode) Io.Cancelable!Outcome(File) {
        const args = .{ path.number(), path.name.ptr, path.name.len, @as(u13, @bitCast(mode)) };
        return engine.openWith(io, "open", args);
    }

    /// Runs an operation that gives a file.
    fn openWith(engine: *Engine, io: Io, comptime name: []const u8, args: anytype) Io.Cancelable!Outcome(File) {
        switch (try engine.run(io, Native.start, .{ engine.native, name, args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = .{ .engine = engine, .number = completion.value } };
            },
        }
    }

    /// Creates a pipe. A canceled call closes its ends if they were there by then. On Windows reading
    /// and writing them needs the quirk `pool_may_wait`.
    pub fn pipe(engine: *Engine, io: Io) Io.Cancelable!Outcome(File.Pipe) {
        switch (try engine.run(io, Native.start, .{ engine.native, "pipe", .{} })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = .{
                    .reader = .{ .engine = engine, .number = completion.value },
                    .writer = .{ .engine = engine, .number = completion.second },
                } };
            },
        }
    }

    /// Starts a program. `deinit` does not end the child. If the task is canceled once the program
    /// runs, this still returns the child.
    pub fn spawn(engine: *Engine, io: Io, command: Command) Io.Cancelable!Outcome(Child) {
        const raw: native_api.Command = .{
            .program = command.program.ptr,
            .program_len = command.program.len,
            .arguments = command.arguments.ptr,
            .arguments_len = command.arguments.len,
            .environment = command.environment.ptr,
            .environment_len = command.environment.len,
            .directory = command.directory.ptr,
            .directory_len = command.directory.len,
            .input = if (command.stdin) |file| file.number else 0,
            .output = if (command.stdout) |file| file.number else 0,
            .@"error" = if (command.stderr) |file| file.number else 0,
            .flags = @intFromBool(command.inherit_environment),
        };
        // The library copies the command before it returns.
        const pointer: *const native_api.Command = &raw;
        switch (try engine.run(io, Native.start, .{ engine.native, "spawn", .{pointer} })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = .{
                    .engine = engine,
                    .number = completion.value,
                    .id = @truncate(completion.second),
                } };
            },
        }
    }

    /// Waits for one of these signals, and takes it. `blockSignals` must have named them before `init`.
    ///
    /// One call takes one signal. A signal that came earlier is still there, but one that came several
    /// times counts once, except for a real-time signal. macOS needs the quirk
    /// `signal_wait_may_block`. On Windows `interrupt` needs `console_interrupt_may_never_come`, and
    /// `hangup` and `terminate` need `console_end_notify_only`.
    pub fn waitSignal(engine: *Engine, io: Io, signals: []const Signal) Io.Cancelable!Outcome(ReceivedSignal) {
        const numbers = signalNumbers(signals);
        // The library reads the numbers before it returns.
        const list: [*]const u32 = &numbers;
        switch (try engine.run(io, Native.start, .{ engine.native, "wait_signal", .{ list, signals.len } })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                const raw = native_api.signalOf(&completion) orelse return .{ .failed = .{ .kind = .other } };
                return .{ .completed = .{
                    .signal = @fromBackingInt(raw.signal),
                    .origin = if (raw.known == 0) null else .{
                        .code = raw.code,
                        .sender = raw.sender,
                        .sender_user = raw.sender_user,
                        .value = raw.value,
                        .pointer = raw.pointer,
                    },
                } };
            },
        }
    }

    /// Finds addresses of a host, at most 16 and as many as `buffer` has room for. Without a family
    /// they are of IPv4 and IPv6. Each gets the port. Except on Windows this needs the quirk
    /// `dns_may_block`: a lookup that runs cannot be canceled.
    pub fn resolve(engine: *Engine, io: Io, host: []const u8, port: u16, family: ?Address.Family, buffer: []Address) Io.Cancelable!Outcome([]Address) {
        const number: u32 = if (family) |one| @backingInt(one) else 0;
        const args = .{ host.ptr, host.len, port, number };
        switch (try engine.run(io, Native.start, .{ engine.native, "resolve", args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                for (buffer, 0..) |*room, index| {
                    const raw = native_api.addressOf(&completion, index) orelse
                        return .{ .completed = buffer[0..index] };
                    room.* = Address.fromNative(raw) catch
                        return .{ .failed = .{ .kind = .unsupported } };
                }
                return .{ .completed = buffer };
            },
        }
    }

    /// Reads the metadata of a file, or of a symbolic link itself.
    pub fn stat(engine: *Engine, io: Io, path: Path, links: Links) Io.Cancelable!Outcome(File.Metadata) {
        const args = .{ path.number(), path.name.ptr, path.name.len, @backingInt(links) };
        switch (try engine.run(io, Native.start, .{ engine.native, "stat", args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                const found = native_api.metadata(&completion) orelse
                    return .{ .failed = .{ .kind = .other } };
                return .{ .completed = .{
                    .kind = native_api.known(&found, "KIND", @as(File.Metadata.Kind, @fromBackingInt(found.kind))),
                    .permissions = native_api.known(&found, "PERMISSIONS", found.permissions),
                    .size = native_api.known(&found, "SIZE", found.size),
                    .links = native_api.known(&found, "LINKS", found.links),
                    .inode = native_api.known(&found, "INODE", found.inode),
                    .modified = native_api.known(&found, "MODIFIED", @as(Io.Timestamp, .fromNanoseconds(
                        @as(i96, found.modified_seconds) * std.time.ns_per_s + found.modified_nanoseconds,
                    ))),
                } };
            },
        }
    }

    pub fn createDirectory(engine: *Engine, io: Io, path: Path) Io.Cancelable!Outcome(void) {
        return engine.do(io, "create_directory", .{ path.number(), path.name.ptr, path.name.len });
    }

    /// Removes a file, or a symbolic link itself.
    pub fn removeFile(engine: *Engine, io: Io, path: Path) Io.Cancelable!Outcome(void) {
        return engine.do(io, "remove_file", .{ path.number(), path.name.ptr, path.name.len });
    }

    /// Removes an empty directory.
    pub fn removeDirectory(engine: *Engine, io: Io, path: Path) Io.Cancelable!Outcome(void) {
        return engine.do(io, "remove_directory", .{ path.number(), path.name.ptr, path.name.len });
    }

    /// Renames a file or directory. It replaces a file that has the new name.
    pub fn rename(engine: *Engine, io: Io, old: Path, new: Path) Io.Cancelable!Outcome(void) {
        return engine.do(io, "rename", .{
            old.number(), old.name.ptr, old.name.len, new.number(), new.name.ptr, new.name.len,
        });
    }

    /// Creates a symbolic link that says `target`.
    pub fn symlink(engine: *Engine, io: Io, target: []const u8, path: Path) Io.Cancelable!Outcome(void) {
        return engine.do(io, "symlink", .{
            target.ptr, target.len, path.number(), path.name.ptr, path.name.len,
        });
    }

    /// Gives a file another name.
    pub fn link(engine: *Engine, io: Io, old: Path, new: Path, links: Links) Io.Cancelable!Outcome(void) {
        return engine.do(io, "link", .{
            old.number(), old.name.ptr, old.name.len,       new.number(),
            new.name.ptr, new.name.len, @backingInt(links),
        });
    }

    /// Reads an extended attribute of the file at `path` into the start of `buffer`.
    pub fn attribute(engine: *Engine, io: Io, path: []const u8, name: []const u8, buffer: []u8) Io.Cancelable!Outcome(usize) {
        return engine.getAttribute(io, 0, path, name, buffer);
    }

    /// Writes an extended attribute of the file at `path`.
    pub fn setAttribute(engine: *Engine, io: Io, path: []const u8, name: []const u8, value: []const u8, mode: File.AttributeMode) Io.Cancelable!Outcome(void) {
        return engine.putAttribute(io, 0, path, name, value, mode);
    }

    fn getAttribute(engine: *Engine, io: Io, file: u64, path: []const u8, name: []const u8, buffer: []u8) Io.Cancelable!Outcome(usize) {
        const args = .{ file, path.ptr, path.len, name.ptr, name.len, buffer.len };
        return fill(try engine.run(io, Native.start, .{ engine.native, "get_attribute", args }), buffer);
    }

    fn putAttribute(engine: *Engine, io: Io, file: u64, path: []const u8, name: []const u8, value: []const u8, mode: File.AttributeMode) Io.Cancelable!Outcome(void) {
        return engine.do(io, "set_attribute", .{
            file, path.ptr, path.len, name.ptr, name.len, value.ptr, value.len, @backingInt(mode),
        });
    }

    /// Copies the bytes of a completion to the start of `buffer`.
    fn fill(result: Outcome(Completion), buffer: []u8) Outcome(usize) {
        switch (result) {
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
};

/// A cipher that encrypts and authenticates.
pub const Cipher = enum(u32) {
    /// AES-128-GCM.
    aes_128_gcm = 0x101,
    /// AES-256-GCM.
    aes_256_gcm = 0x102,
    /// ChaCha20-Poly1305.
    chacha20_poly1305 = 0x103,
    /// XChaCha20-Poly1305, whose nonce has 24 bytes.
    xchacha20_poly1305 = 0x104,
    /// AES-128-GCM-SIV.
    aes_128_gcm_siv = 0x105,
    /// AES-256-GCM-SIV.
    aes_256_gcm_siv = 0x106,
};

/// A hash function.
pub const Hash = enum(u32) {
    /// SHA-256.
    sha_256 = 0x201,
    /// SHA-384.
    sha_384 = 0x202,
    /// SHA-512.
    sha_512 = 0x203,
    /// SHA3-256.
    sha3_256 = 0x204,
    /// SHA3-384.
    sha3_384 = 0x205,
    /// SHA3-512.
    sha3_512 = 0x206,
    /// BLAKE2b with 32 bytes.
    blake2b_256 = 0x207,
    /// BLAKE2b with 64 bytes.
    blake2b_512 = 0x208,
    /// BLAKE2s with 32 bytes.
    blake2s_256 = 0x209,
    /// BLAKE3 with 32 bytes.
    blake3 = 0x20a,
    /// BLAKE3 with 1 to 64 bytes, which `out.len` tells.
    blake3_xof = 0x20b,
    /// SHAKE128 with 1 to 64 bytes, which `out.len` tells.
    shake128 = 0x20c,
    /// SHAKE256 with 1 to 64 bytes, which `out.len` tells.
    shake256 = 0x20d,
};

/// A message authentication code.
pub const Mac = enum(u32) {
    /// HMAC with SHA-256.
    hmac_sha_256 = 0x301,
    /// HMAC with SHA-384.
    hmac_sha_384 = 0x302,
    /// HMAC with SHA-512.
    hmac_sha_512 = 0x303,
    /// HMAC with SHA3-256.
    hmac_sha3_256 = 0x304,
    /// HMAC with SHA3-512.
    hmac_sha3_512 = 0x305,
    /// BLAKE2b with a key of 1 to 64 bytes.
    blake2b_mac = 0x306,
    /// BLAKE2s with a key of 1 to 32 bytes.
    blake2s_mac = 0x307,
    /// BLAKE3 with a key of 32 bytes.
    blake3_keyed = 0x308,
};

/// A function that derives keys.
pub const KeyDerivation = enum(u32) {
    /// HKDF with SHA-256.
    hkdf_sha_256 = 0x401,
    /// HKDF with SHA-384.
    hkdf_sha_384 = 0x402,
    /// HKDF with SHA-512.
    hkdf_sha_512 = 0x403,
    /// BLAKE3 with a context in UTF-8 as `info`.
    blake3_derive_key = 0x404,
};

/// A signature scheme.
pub const SignatureScheme = enum(u32) {
    /// Ed25519.
    ed25519 = 0x501,
    /// ECDSA on P-256 with SHA-256.
    ecdsa_p256_sha_256 = 0x502,
    /// ECDSA on P-256 with SHA-384, only to verify.
    ecdsa_p256_sha_384 = 0x503,
    /// ECDSA on P-384 with SHA-256, only to verify.
    ecdsa_p384_sha_256 = 0x504,
    /// ECDSA on P-384 with SHA-384.
    ecdsa_p384_sha_384 = 0x505,
    /// RSA-PSS with SHA-256.
    rsa_pss_sha_256 = 0x506,
    /// RSA-PSS with SHA-384.
    rsa_pss_sha_384 = 0x507,
    /// RSA-PSS with SHA-512.
    rsa_pss_sha_512 = 0x508,
    /// RSA of PKCS #1 1.5 with SHA-256, only to verify.
    rsa_pkcs1_sha_256 = 0x509,
    /// RSA of PKCS #1 1.5 with SHA-384, only to verify.
    rsa_pkcs1_sha_384 = 0x50a,
    /// RSA of PKCS #1 1.5 with SHA-512, only to verify.
    rsa_pkcs1_sha_512 = 0x50b,
};

/// A way to agree on a secret.
pub const KeyExchange = enum(u32) {
    /// X25519.
    x25519 = 0x601,
    /// ECDH on P-256. The key of the other side is an uncompressed point.
    ecdh_p256 = 0x602,
    /// ECDH on P-384. The key of the other side is an uncompressed point.
    ecdh_p384 = 0x603,
    /// ML-KEM-768. The key is the seed of 64 bytes, and `data` the encapsulated secret.
    ml_kem_768 = 0x604,
};

/// What seals data for the owner of a key: HPKE with a key exchange and a cipher.
pub const SealSuite = enum(u32) {
    /// HPKE with X25519, HKDF-SHA256 and AES-128-GCM.
    x25519_aes_128_gcm = 0x701,
    /// HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305.
    x25519_chacha20_poly1305 = 0x702,
    /// HPKE with P-256, HKDF-SHA256 and AES-128-GCM.
    p256_aes_128_gcm = 0x703,
    /// HPKE with P-384, HKDF-SHA384 and AES-256-GCM.
    p384_aes_256_gcm = 0x704,
    /// HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM.
    ml_kem_768_aes_128_gcm = 0x705,
};

/// A compressed format.
pub const Compression = enum(u32) {
    /// Zstandard.
    zstd = 0x801,
    /// LZ4 without a frame.
    lz4_block = 0x802,
    /// LZ4 with a frame.
    lz4_frame = 0x803,
    /// DEFLATE without a header.
    deflate = 0x804,
    /// gzip.
    gzip = 0x805,
    /// zlib.
    zlib = 0x806,
    /// Brotli.
    brotli = 0x807,
};

/// A checksum.
pub const Checksum = enum(u32) {
    /// CRC-32 of IEEE 802.3.
    crc32 = 0x901,
    /// CRC-32C.
    crc32c = 0x902,
    /// Adler-32.
    adler32 = 0x903,
    /// xxHash64. It takes a seed.
    xxhash64 = 0x904,
    /// XXH3 with 64 bits. It takes a seed.
    xxh3_64 = 0x905,
};

/// A key for signatures.
pub const Key = struct {
    bytes: []const u8,
    /// It is a DER record, PKCS #8 for a secret key and SPKI for a public one, and not as the scheme has
    /// it. RSA needs one.
    der: bool = false,
};

/// What a sealed message is bound to. Both sides must give the same.
pub const SealContext = struct {
    /// At most 128 bytes.
    info: []const u8 = "",
    /// At most 64 bytes.
    associated: []const u8 = "",
};

/// Whether to use the target of a symbolic link or the link itself.
/// A signal. For a child process Windows has only `kill`, which ends a process at once.
pub const Signal = enum(u32) {
    kill = 1,
    hangup,
    interrupt,
    quit,
    terminate,
    user1,
    user2,
    pipe,
    alarm,
    virtual_alarm,
    profile,
    child,
    @"continue",
    terminal_stop,
    terminal_input,
    terminal_output,
    window_change,
    urgent,
    io,
    cpu_limit,
    /// Those of `realTimeSignal`.
    _,
};

/// The real-time signal `offset`, only for `blockSignals` and `Engine.waitSignal`.
pub fn realTimeSignal(offset: u6) Signal {
    return @fromBackingInt(@as(u32, native_api.real_time_signal) + offset);
}

/// The most signals of one call, which is more than there are.
const max_signals = 128;

fn signalNumbers(signals: []const Signal) [max_signals]u32 {
    var numbers: [max_signals]u32 = undefined;
    const len = @min(signals.len, max_signals);
    for (signals[0..len], numbers[0..len]) |signal, *number| number.* = @backingInt(signal);
    return numbers;
}

/// Keeps signals for `Engine.waitSignal`, so that they no longer do what they usually do.
///
/// On Unix this blocks them on this thread and on those that it starts later. A signal still ends the
/// process if any other thread does not block it. So call this first in `main`, before any thread or
/// `io.concurrent`. On Windows only `interrupt` (Ctrl-C), `quit` (Ctrl-Break), `hangup` and
/// `terminate` exist. The last two are only told: Windows ends the process anyway.
pub fn blockSignals(signals: []const Signal) Error!void {
    const numbers = signalNumbers(signals);
    if (native_api.blockSignals(&numbers, signals.len)) |failed| return failed.kind.err();
}

/// A signal that `Engine.waitSignal` took.
pub const ReceivedSignal = struct {
    signal: Signal,
    /// Null where the system does not tell it, as on macOS and Windows.
    origin: ?Origin,

    pub const Origin = struct {
        /// The system's own `si_code`.
        code: i32,
        /// The process that sent it, or 0 if `code` names none.
        sender: u32,
        sender_user: u32,
        /// The value sent with it, as an integer and as a pointer.
        value: i32,
        pointer: u64,
    };
};

/// A program to start. The child gets only what is named here, unlike with `std.process`.
pub const Command = struct {
    /// A path, which is not looked up in `PATH`.
    program: []const u8,
    /// Each argument after the program's own name, with a zero byte after it: `"-l\x00/tmp\x00"`.
    arguments: []const u8 = "",
    /// Each variable as `NAME=value`, with a zero byte after it. A later one replaces an earlier one.
    environment: []const u8 = "",
    /// Give the child the variables of this process too.
    inherit_environment: bool = false,
    /// Where the child starts. The program's path must then not be relative. Empty means the
    /// directory of this process.
    directory: []const u8 = "",
    /// Null means the null device. The engine closes these files here once the operation has started.
    /// `Engine.pipe` makes some.
    stdin: ?File = null,
    stdout: ?File = null,
    /// May be the same file as `stdout`.
    stderr: ?File = null,
};

/// Address space that `Engine.reserve` reserved, in granules of one size. A granule is a buffer that
/// the engine keeps. While an operation uses it, others give `error.Busy`. The address space stays
/// until the engine ends.
pub const Memory = struct {
    engine: *Engine,
    number: u64,

    /// What can be behind the granules.
    pub const Backing = enum(u32) {
        memory = 0,
        /// Files, by `map`. Only the system reads and writes them: `read` and `write` refuse them.
        files = 1,
    };

    pub const Granules = struct { first: u32, count: u32 = 1 };

    /// After `dont_need` a granule reads as zero. macOS and the BSDs have only `will_need`.
    pub const Advice = enum(u32) {
        will_need = 1,
        dont_need = 2,
        cold = 3,
        page_out = 4,
        populate_read = 5,
        populate_write = 6,
        huge_pages = 7,
        no_huge_pages = 8,
    };

    /// Puts memory behind granules that have nothing behind them. It reads as zero. Except on Linux
    /// and Windows this needs the quirk `lazy_commit`.
    pub fn commit(memory: Memory, io: Io, granules: Granules) Io.Cancelable!Outcome(void) {
        return memory.engine.do(io, "commit", .{ memory.number, granules.first, granules.count });
    }

    /// Takes the memory of granules away. Their bytes are lost. Except on Linux and Windows this
    /// needs the quirk `decommit_may_lose_granules`.
    pub fn decommit(memory: Memory, io: Io, granules: Granules) Io.Cancelable!Outcome(void) {
        return memory.engine.do(io, "decommit", .{ memory.number, granules.first, granules.count });
    }

    /// Maps a file into granules that were reserved for files. What is read into them changes the
    /// file, which is open to read and write. The offset is a multiple of the size of a page, and of
    /// 65536 on Windows. Except on Linux and Windows this needs the quirk `map_may_lose_granules`.
    pub fn map(memory: Memory, io: Io, granules: Granules, file: File, offset: u64) Io.Cancelable!Outcome(void) {
        if (file.engine != memory.engine) return .{ .failed = .{ .kind = .invalid_input } };
        return memory.engine.do(io, "map", .{ memory.number, granules.first, granules.count, file.number, offset });
    }

    /// Takes a file out of granules. The quirk is that of `map`.
    pub fn unmap(memory: Memory, io: Io, granules: Granules) Io.Cancelable!Outcome(void) {
        return memory.engine.do(io, "unmap", .{ memory.number, granules.first, granules.count });
    }

    /// Tells the system how a granule will be used.
    pub fn advise(memory: Memory, io: Io, granule: u32, advice: Advice) Io.Cancelable!Outcome(void) {
        return memory.engine.do(io, "advise_memory", .{ memory.number, granule, @backingInt(advice) });
    }

    /// Copies `data` to the start of a granule that has memory, and returns the number of bytes.
    pub fn write(memory: Memory, io: Io, granule: u32, data: []const u8) Io.Cancelable!Outcome(usize) {
        const args = .{ memory.number, granule, data.ptr, data.len };
        return File.transferred(try memory.engine.run(io, Native.start, .{ memory.engine.native, "write_memory", args }));
    }

    /// Fills `buffer` with the first bytes of a granule that has memory.
    pub fn read(memory: Memory, io: Io, granule: u32, buffer: []u8) Io.Cancelable!Outcome(usize) {
        const args = .{ memory.number, granule, buffer.len };
        return Engine.fill(try memory.engine.run(io, Native.start, .{ memory.engine.native, "read_memory", args }), buffer);
    }

    /// Reads from a file into a granule, at most until the end of the granule. Returns the number of
    /// bytes. 0 is the end of the file. The offset is that of `File.read`.
    pub fn readFile(memory: Memory, io: Io, granule: u32, file: File, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const refused: Outcome(usize) = .{ .failed = .{ .kind = .invalid_input } };
        if (file.engine != memory.engine) return refused;
        const start = File.position(offset) orelse return refused;
        const args = .{ file.number, start, memory.number, granule };
        return File.transferred(try memory.engine.run(io, Native.start, .{ memory.engine.native, "read_to_memory", args }));
    }

    /// Writes the first `len` bytes of a granule to a file, and returns how many, maybe fewer.
    pub fn writeFile(memory: Memory, io: Io, granule: u32, len: usize, file: File, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const refused: Outcome(usize) = .{ .failed = .{ .kind = .invalid_input } };
        if (file.engine != memory.engine) return refused;
        const start = File.position(offset) orelse return refused;
        const args = .{ file.number, start, memory.number, granule, len };
        return File.transferred(try memory.engine.run(io, Native.start, .{ memory.engine.native, "write_from_memory", args }));
    }
};

/// A child process. Call `wait` or `release` once for each, or it stays a zombie on Unix.
pub const Child = struct {
    engine: *Engine,
    number: u64,
    /// Its number in the system.
    id: u32,

    pub const Exit = union(enum) {
        code: u32,
        /// The system's number of the signal that ended the child.
        signal: u32,
    };

    /// `observe` lets the child be waited for again.
    pub const Wait = enum(u32) { reap = 0, observe = 1 };

    /// Returns once the child has ended. Meanwhile every other use of the child gives `error.Busy`:
    /// cancel the wait first, for example to end the child after some time.
    pub fn wait(child: Child, io: Io, mode: Wait) Io.Cancelable!Outcome(Exit) {
        const args = .{ child.number, @backingInt(mode) };
        switch (try child.engine.run(io, Native.start, .{ child.engine.native, "wait_child", args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = if (completion.second == 0)
                    .{ .code = @truncate(completion.value) }
                else
                    .{ .signal = @truncate(completion.second) } };
            },
        }
    }

    /// The child must still be waited for, also after `.kill`.
    pub fn sendSignal(child: Child, signal: Signal) Error!void {
        if (child.engine.native.signalChild(child.number, @backingInt(signal))) |failed| return failed.kind.err();
    }

    /// Forgets the child, which runs on.
    pub fn release(child: Child) Error!void {
        if (child.engine.native.releaseChild(child.number)) |failed| return failed.kind.err();
    }
};

pub const Links = enum(u32) { follow = 0, no_follow = 1 };

/// A path, which starts at an open directory or at the current one.
pub const Path = struct {
    directory: ?File = null,
    name: []const u8,

    pub fn of(name: []const u8) Path {
        return .{ .name = name };
    }

    fn number(path: Path) u64 {
        return if (path.directory) |directory| directory.number else 0;
    }
};

/// An open file or directory. `Engine.deinit` closes it at the latest. The fields are private.
pub const File = struct {
    engine: *Engine,
    number: u64,

    pub const Mode = packed struct(u13) {
        read: bool = false,
        write: bool = false,
        /// Create the file if it does not exist. Needs `write`.
        create: bool = false,
        /// Empty the file. Needs `write`.
        truncate: bool = false,
        /// Fail if the file exists. Needs `create`.
        exclusive: bool = false,
        /// Go around the system's cache, which demands aligned offsets and sizes.
        direct: bool = false,
        /// The file will be read from start to end.
        sequential: bool = false,
        /// The file will be read in no order.
        random: bool = false,
        /// Fail if the path leaves the file system where it starts.
        same_file_system: bool = false,
        /// Fail if the path goes through a link that the system makes up, such as those in /proc.
        no_magic_links: bool = false,
        /// Fail if any part of the path is a symbolic link.
        no_symlinks: bool = false,
        /// Fail if the path leaves the directory where it starts.
        beneath: bool = false,
        /// Treat the directory where the path starts as the root directory.
        in_root: bool = false,
    };

    /// A part of a file. A length of 0 means up to the end.
    pub const Range = struct {
        offset: u64 = 0,
        len: u64 = 0,
    };

    pub const SyncSteps = packed struct(u3) {
        wait_before: bool = false,
        write: bool = false,
        wait_after: bool = false,
    };

    pub const LockMode = packed struct(u2) {
        shared: bool = false,
        /// Fail with `would_block` if another holds the lock.
        no_wait: bool = false,
    };

    pub const Allocation = enum(u32) {
        /// Reserve space, and make the file longer if the range ends after it.
        reserve = 0,
        /// Reserve space and keep the file's length.
        keep_size = 1,
        /// Release the space, which then reads as zeros.
        punch_hole = 2,
        /// Make the range read as zeros.
        zero = 3,
    };

    pub const Advice = enum(u32) {
        normal = 0,
        random = 1,
        sequential = 2,
        will_need = 3,
        dont_need = 4,
        no_reuse = 5,
    };

    pub const AttributeMode = enum(u32) { set = 0, create = 1, replace = 2 };

    /// What the system told about a file. What it did not tell is null.
    pub const Metadata = struct {
        kind: ?Metadata.Kind,
        permissions: ?u32,
        size: ?u64,
        links: ?u32,
        inode: ?u64,
        /// The last change of the content.
        modified: ?Io.Timestamp,

        pub const Kind = enum(u32) {
            other = 0,
            file = 1,
            directory = 2,
            symlink = 3,
            fifo = 4,
            socket = 5,
            character_device = 6,
            block_device = 7,
        };
    };

    /// A path that starts at this directory.
    pub fn at(file: File, name: []const u8) Path {
        return .{ .directory = file, .name = name };
    }

    /// Closes the file now, also in a canceled task. `error.Busy` means that an operation still uses
    /// it.
    pub fn close(file: File) Error!void {
        if (file.engine.native.close(file.number)) |failed| return failed.kind.err();
    }

    /// Closes the file on the engine, and returns what the system reports only then.
    pub fn closeWait(file: File, io: Io) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "close", .{file.number});
    }

    /// Writes the file through to storage.
    pub fn sync(file: File, io: Io) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "sync", .{ file.number, 0 });
    }

    /// As `sync`, but metadata that reading the data does not need may stay behind.
    pub fn syncData(file: File, io: Io) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "sync", .{ file.number, 1 });
    }

    /// Writes a range to storage. It covers no metadata, so the data may not survive a power
    /// failure.
    pub fn syncRange(file: File, io: Io, range: Range, steps: SyncSteps) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "sync_range", .{ file.number, range.offset, range.len, @as(u3, @bitCast(steps)) });
    }

    /// Reserves, releases or zeroes the space of a range, whose length must not be 0.
    pub fn allocate(file: File, io: Io, range: Range, how: Allocation) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "allocate", .{ file.number, range.offset, range.len, @backingInt(how) });
    }

    /// Sets the length. What is added reads as zeros.
    pub fn truncate(file: File, io: Io, len: u64) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "truncate", .{ file.number, len });
    }

    /// Tells the system how a range will be used.
    pub fn advise(file: File, io: Io, range: Range, advice: Advice) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "advise", .{ file.number, range.offset, range.len, @backingInt(advice) });
    }

    /// Locks a range until `unlock` or until the file is closed.
    pub fn lock(file: File, io: Io, range: Range, mode: LockMode) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "lock", .{ file.number, range.offset, range.len, @as(u2, @bitCast(mode)) });
    }

    /// Releases a lock, given as for `lock`.
    pub fn unlock(file: File, io: Io, range: Range) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "unlock", .{ file.number, range.offset, range.len });
    }

    /// Reads an extended attribute into the start of `buffer`.
    pub fn attribute(file: File, io: Io, name: []const u8, buffer: []u8) Io.Cancelable!Outcome(usize) {
        return file.engine.getAttribute(io, file.number, "", name, buffer);
    }

    /// Writes an extended attribute.
    pub fn setAttribute(file: File, io: Io, name: []const u8, value: []const u8, mode: AttributeMode) Io.Cancelable!Outcome(void) {
        return file.engine.putAttribute(io, file.number, "", name, value, mode);
    }

    /// Reads into the start of `buffer`, and returns the number of bytes. 0 is the end of the file.
    ///
    /// Without an offset this uses the file's own position, which Windows refuses for a file that
    /// has offsets.
    pub fn read(file: File, io: Io, buffer: []u8, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const start = position(offset) orelse return .{ .failed = .{ .kind = .invalid_input } };
        const native = file.engine.native;
        return Engine.fill(try file.engine.run(io, Native.read, .{ native, file.number, start, buffer.len }), buffer);
    }

    /// Writes a copy of `data`, and returns the number of bytes written, maybe fewer.
    pub fn write(file: File, io: Io, data: []const u8, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const start = position(offset) orelse return .{ .failed = .{ .kind = .invalid_input } };
        return transferred(try file.engine.run(io, Native.write, .{ file.engine.native, file.number, start, data }));
    }

    /// The most buffers of `readVectored` and `writeVectored`.
    pub const max_parts = native_api.max_parts;

    /// Reads into buffers, filled from first to last, and returns the number of bytes. There are 1
    /// to `max_parts` of them, none of them empty.
    pub fn readVectored(file: File, io: Io, buffers: []const []u8, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const start = position(offset) orelse return .{ .failed = .{ .kind = .invalid_input } };
        const native = file.engine.native;
        switch (try file.engine.run(io, Native.readVectored, .{ native, file.number, start, buffers })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                for (buffers, 0..) |buffer, index| {
                    const data = native_api.part(&completion, index);
                    @memcpy(buffer[0..data.len], data);
                }
                return .{ .completed = completion.transferred };
            },
        }
    }

    /// Writes a copy of the data, from first to last, and returns the number of bytes written, maybe
    /// fewer. There are 1 to `max_parts` parts, none of them empty.
    pub fn writeVectored(file: File, io: Io, data: []const []const u8, offset: ?u64) Io.Cancelable!Outcome(usize) {
        const start = position(offset) orelse return .{ .failed = .{ .kind = .invalid_input } };
        return transferred(try file.engine.run(io, Native.writeVectored, .{ file.engine.native, file.number, start, data }));
    }

    /// Copies up to `len` bytes from another file of the same engine inside the system, and returns
    /// how many. 0 is the end of that file. Linux and FreeBSD only.
    pub fn copyRange(file: File, io: Io, offset: ?u64, from: File, from_offset: ?u64, len: u32) Io.Cancelable!Outcome(usize) {
        return file.move(io, "copy_range", offset, from, from_offset, len);
    }

    /// Moves up to `len` bytes from another file of the same engine inside the system, and returns
    /// how many. One of the two is a pipe, which has no offset. It waits while the input is empty or
    /// the output is full. 0 is the end of the input. Linux only.
    pub fn splice(file: File, io: Io, offset: ?u64, from: File, from_offset: ?u64, len: u32) Io.Cancelable!Outcome(usize) {
        return file.move(io, "splice", offset, from, from_offset, len);
    }

    /// Moves up to `len` bytes from another file of the same engine, by the best way that the
    /// system has. Each of the two is a file, a pipe, a stream socket or a device. If the system
    /// cannot move the bytes itself, they go through a buffer of the engine, at most 16 KiB of them
    /// at a time. A file needs an offset and must not be open for direct I/O. A pipe, a socket or a
    /// device has no offset. Returns how many were moved; 0 is the end of the input. If it is
    /// canceled or fails, bytes that it took from a pipe, a socket or a device can be lost.
    pub fn transfer(file: File, io: Io, offset: ?u64, from: File, from_offset: ?u64, len: u32) Io.Cancelable!Outcome(usize) {
        return file.move(io, "transfer", offset, from, from_offset, len);
    }

    /// Copies up to `len` bytes from one pipe to this one. They stay in the first. Otherwise it is
    /// like `splice`.
    pub fn tee(file: File, io: Io, from: File, len: u32) Io.Cancelable!Outcome(usize) {
        if (from.engine != file.engine) return .{ .failed = .{ .kind = .invalid_input } };
        const args = .{ from.number, file.number, len };
        return transferred(try file.engine.run(io, Native.start, .{ file.engine.native, "tee", args }));
    }

    fn move(file: File, io: Io, comptime name: []const u8, offset: ?u64, from: File, from_offset: ?u64, len: u32) Io.Cancelable!Outcome(usize) {
        const refused: Outcome(usize) = .{ .failed = .{ .kind = .invalid_input } };
        if (from.engine != file.engine) return refused;
        const to_start = position(offset) orelse return refused;
        const from_start = position(from_offset) orelse return refused;
        const args = .{ from.number, from_start, file.number, to_start, len };
        return transferred(try file.engine.run(io, Native.start, .{ file.engine.native, name, args }));
    }

    /// Reads a pipe or a device with one operation until its end. It needs
    /// `Engine.Config.stream_buffers`.
    pub fn readStream(file: File, io: Io, allocator: std.mem.Allocator, stream: *Stream([]const u8)) Outcome(void) {
        return stream.items.start(io, allocator, file, "read_stream");
    }

    /// The ends of a pipe. Close both.
    pub const Pipe = struct { reader: File, writer: File };

    /// What a file that was opened with `direct` needs. The library aligns the memory itself.
    pub const Alignment = struct {
        /// Divides each offset.
        offset: u64,
        /// Divides the length of each buffer.
        len: u64,
        /// The most bytes of one operation, or null for no limit.
        max_len: ?u64,
    };

    /// What direct I/O on the file needs, or null if it was opened without `direct`.
    pub fn directAlignment(file: File) Outcome(?Alignment) {
        switch (file.engine.native.directAlignment(file.number)) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |raw| return .{ .completed = if (raw.offset == 0) null else .{
                .offset = raw.offset,
                .len = raw.len,
                .max_len = if (raw.max_len == 0) null else raw.max_len,
            } },
        }
    }

    /// Waits until a socket, pipe or device is ready for one of `interest`, and returns what holds.
    pub fn poll(file: File, io: Io, interest: Ready) Io.Cancelable!Outcome(Ready) {
        const args = .{ file.number, @as(u5, @bitCast(interest)) };
        switch (try file.engine.run(io, Native.start, .{ file.engine.native, "poll", args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = @bitCast(@as(u5, @truncate(completion.value))) };
            },
        }
    }

    /// Waits for one of these changes of the file or directory, and returns what happened. Linux
    /// needs io_uring, and illumos and Solaris need the quirk `watch_misses_truncation`. Windows
    /// takes only a directory, and only changes of its entries and attributes.
    pub fn watch(file: File, io: Io, changes: Changes) Io.Cancelable!Outcome(Changes) {
        return switch (try file.engine.ask(io, "watch", .{ file.number, @as(u7, @bitCast(changes)) })) {
            .failed => |failed| .{ .failed = failed },
            .completed => |value| .{ .completed = @bitCast(@as(u7, @truncate(value))) },
        };
    }

    /// Waits for the work behind a `sync_file` of Linux, such as that of a GPU.
    pub fn waitFence(file: File, io: Io) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "fence_wait", .{file.number});
    }

    /// Waits until a client opens the pipe of this server end. Windows only.
    pub fn connectPipe(file: File, io: Io) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "pipe_connect", .{file.number});
    }

    /// Disconnects the client of this server end. What it did not read is lost. Windows only.
    pub fn disconnectPipe(file: File, io: Io) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "pipe_disconnect", .{file.number});
    }

    /// Puts a serial line in raw mode with these settings. If the system does not take all of them,
    /// it gets the old ones back.
    pub fn configureSerial(file: File, io: Io, settings: SerialSettings) Io.Cancelable!Outcome(void) {
        const raw: native_api.Serial = .{
            .baud = settings.baud,
            .data_bits = settings.data_bits,
            .parity = @backingInt(settings.parity),
            .stop_bits = settings.stop_bits,
            .flow = @backingInt(settings.flow),
        };
        // The library copies the settings before it returns.
        const pointer: *const native_api.Serial = &raw;
        return file.engine.do(io, "serial_configure", .{ file.number, pointer });
    }

    /// Discards bytes of a serial line that were not read, or not sent.
    pub fn discardSerial(file: File, io: Io, queues: SerialQueues) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "serial_discard", .{ file.number, @as(u2, @bitCast(queues)) });
    }

    /// Refuses further opens of a serial line, or allows them again.
    pub fn setExclusive(file: File, io: Io, exclusive: bool) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "serial_exclusive", .{ file.number, @intFromBool(exclusive) });
    }

    /// Waits until a serial line has sent everything. This needs the quirk `pool_may_wait`.
    pub fn drainSerial(file: File, io: Io) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "serial_drain", .{file.number});
    }

    /// Waits for one of these events of a serial line, and returns what happened. Linux needs the
    /// quirk `pool_may_wait`. Only Linux and Windows have this.
    pub fn waitSerial(file: File, io: Io, events: LineEvents) Io.Cancelable!Outcome(LineEvents) {
        return switch (try file.engine.ask(io, "serial_wait", .{ file.number, @as(u9, @bitCast(events)) })) {
            .failed => |failed| .{ .failed = failed },
            .completed => |value| .{ .completed = @bitCast(@as(u9, @truncate(value))) },
        };
    }

    /// Asks an I2C adapter of Linux for its functions, the bits `I2C_FUNC_*`.
    pub fn i2cFunctions(file: File, io: Io) Io.Cancelable!Outcome(u32) {
        return switch (try file.engine.ask(io, "i2c_functions", .{file.number})) {
            .failed => |failed| .{ .failed = failed },
            .completed => |value| .{ .completed = @truncate(value) },
        };
    }

    /// Selects the device that later transfers go to, by its address from 0 to 127.
    pub fn selectI2c(file: File, io: Io, address: u8) Io.Cancelable!Outcome(void) {
        return file.engine.do(io, "i2c_select", .{ file.number, address });
    }

    /// Runs an SMBus transfer with the selected device, and returns the byte or word that it read.
    /// The command and the word to write are 0 for a transfer that has none.
    pub fn transferSmbus(file: File, io: Io, kind: SmbusTransfer, command: u8, word: u16) Io.Cancelable!Outcome(u16) {
        return switch (try file.engine.ask(io, "i2c_transfer", .{ file.number, @backingInt(kind), command, word })) {
            .failed => |failed| .{ .failed = failed },
            .completed => |value| .{ .completed = @truncate(value) },
        };
    }

    /// The argument of a command. Memory that the command writes changes only if it completes.
    pub const RawArgument = union(enum) {
        none,
        integer: i32,
        /// The command reads a copy.
        read: []const u8,
        write: []u8,
        read_write: []u8,

        fn kind(argument: RawArgument) u32 {
            return switch (argument) {
                .none => 0,
                .integer => 1,
                .read => 2,
                .write => 3,
                .read_write => 4,
            };
        }

        fn number(argument: RawArgument) i32 {
            return switch (argument) {
                .integer => |value| value,
                else => 0,
            };
        }

        fn memory(argument: RawArgument) []const u8 {
            return switch (argument) {
                .none, .integer => "",
                inline else => |bytes| bytes,
            };
        }

        fn written(argument: RawArgument) []u8 {
            return switch (argument) {
                .none, .integer, .read => &.{},
                .write, .read_write => |bytes| bytes,
            };
        }
    };

    /// The result of a command, whose memory goes to the start of `written`.
    fn returned(result: Outcome(Completion), written: []u8) Outcome(i32) {
        switch (result) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                const data = native_api.bytes(&completion);
                const len = @min(data.len, written.len);
                @memcpy(written[0..len], data[0..len]);
                return .{ .completed = @bitCast(completion.transferred) };
            },
        }
    }

    /// Runs an `fcntl(2)` command that charon knows, with a number or nothing, and returns its result.
    /// A command that may wait needs the quirk `raw_control_may_block`. Windows has none.
    pub fn fcntl(file: File, io: Io, command: i32, value: ?i32) Io.Cancelable!Outcome(i32) {
        const pointer: ?*const i32 = if (value) |*number| number else null;
        const args = .{ file.number, command, pointer };
        return returned(try file.engine.run(io, Native.start, .{ file.engine.native, "fcntl", args }), &.{});
    }

    /// Runs any `fcntl(2)` command, and returns its result.
    ///
    /// The caller vouches that the command uses only the memory of its argument, keeps no pointer, and
    /// changes nothing that the engine relies on: `O_NONBLOCK`, close-on-exec, duplicates of the
    /// descriptor, and signals to the process. One that charon does not know needs a library built with
    /// `charon_hazmat`, and the quirk `raw_control_may_block`.
    pub fn unsafeFcntl(file: File, io: Io, command: i32, argument: RawArgument) Io.Cancelable!Outcome(i32) {
        const memory = argument.memory();
        const args = .{ file.number, command, argument.kind(), argument.number(), memory.ptr, memory.len };
        return returned(try file.engine.run(io, Native.start, .{ file.engine.native, "unsafe_fcntl", args }), argument.written());
    }

    /// Runs an `ioctl(2)` request, or a control code of Windows, and returns its result. The caller
    /// vouches for it as for `unsafeFcntl`. It needs a library built with `charon_hazmat`, and the quirk
    /// `raw_control_may_block`.
    pub fn unsafeIoctl(file: File, io: Io, request: u64, argument: RawArgument) Io.Cancelable!Outcome(i32) {
        const memory = argument.memory();
        const args = .{ file.number, request, argument.kind(), argument.number(), memory.ptr, memory.len };
        return returned(try file.engine.run(io, Native.start, .{ file.engine.native, "unsafe_ioctl", args }), argument.written());
    }

    /// Gives a command of io_uring to the driver of the file, and returns its result. `payload` has 16 or
    /// 80 bytes. The driver gets a copy of `data`, which changes if the command completes. The caller
    /// vouches for it as for `unsafeFcntl`. It needs a library built with `charon_hazmat`.
    pub fn unsafeUringCommand(file: File, io: Io, command: u32, payload: []const u8, data: []u8) Io.Cancelable!Outcome(i32) {
        const args = .{ file.number, command, payload.ptr, payload.len, data.ptr, data.len };
        return returned(try file.engine.run(io, Native.start, .{ file.engine.native, "unsafe_uring_command", args }), data);
    }

    fn transferred(result: Outcome(Completion)) Outcome(usize) {
        switch (result) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                return .{ .completed = completion.transferred };
            },
        }
    }

    fn position(offset: ?u64) ?u64 {
        const start = offset orelse return native_api.current_position;
        return if (start == native_api.current_position) null else start;
    }
};

test {
    _ = native_api;
    _ = @import("tests.zig");
}

/// The address of a socket.
pub const Address = union(Family) {
    /// A Unix-domain socket without a name.
    unnamed,
    ipv4: struct { bytes: [4]u8, port: u16 },
    ipv6: struct { bytes: [16]u8, port: u16, scope: u32 = 0, flow: u32 = 0 },
    /// The path of a Unix-domain socket. See `unixPath`.
    unix: Name,
    /// A name without a file, on Linux. See `unixAbstract`.
    unix_abstract: Name,
    /// A virtual machine, on Linux and macOS.
    vsock: struct { cid: u32, port: u32 },

    pub const Family = enum(u32) { unnamed = 0, ipv4 = 1, ipv6 = 2, unix = 3, unix_abstract = 4, vsock = 5 };

    /// A path or a name.
    pub const Name = struct {
        buffer: [108]u8 = @splat(0),
        len: u8 = 0,

        fn of(name: []const u8) Error!Name {
            var result: Name = .{};
            if (name.len > result.buffer.len) return error.InvalidInput;
            @memcpy(result.buffer[0..name.len], name);
            result.len = @intCast(name.len);
            return result;
        }

        pub fn slice(name: *const Name) []const u8 {
            return name.buffer[0..name.len];
        }
    };

    pub fn unixPath(path: []const u8) Error!Address {
        return .{ .unix = try .of(path) };
    }

    pub fn unixAbstract(name: []const u8) Error!Address {
        return .{ .unix_abstract = try .of(name) };
    }

    fn toNative(address: Address) native_api.Address {
        var raw = std.mem.zeroes(native_api.Address);
        raw.family = @backingInt(std.meta.activeTag(address));
        switch (address) {
            .unnamed => {},
            .ipv4 => |ip| {
                raw.bytes[0..4].* = ip.bytes;
                raw.port = ip.port;
            },
            .ipv6 => |ip| {
                raw.bytes[0..16].* = ip.bytes;
                raw.port = ip.port;
                raw.number = ip.scope;
                raw.flow = ip.flow;
            },
            .unix, .unix_abstract => |name| {
                raw.bytes = name.buffer;
                raw.len = name.len;
            },
            .vsock => |machine| {
                raw.number = machine.cid;
                raw.port = machine.port;
            },
        }
        return raw;
    }

    fn fromNative(raw: native_api.Address) Error!Address {
        const family = std.enums.fromInt(Family, raw.family) orelse return error.Unsupported;
        const name = raw.bytes[0..@min(raw.len, raw.bytes.len)];
        return switch (family) {
            .unnamed => .unnamed,
            .ipv4 => .{ .ipv4 = .{ .bytes = raw.bytes[0..4].*, .port = @truncate(raw.port) } },
            .ipv6 => .{ .ipv6 = .{
                .bytes = raw.bytes[0..16].*,
                .port = @truncate(raw.port),
                .scope = raw.number,
                .flow = raw.flow,
            } },
            .unix => unixPath(name),
            .unix_abstract => unixAbstract(name),
            .vsock => .{ .vsock = .{ .cid = raw.number, .port = raw.port } },
        };
    }
};

/// What a stream gave and nobody has taken. The task of `Engine.deliver` fills it.
const Items = struct {
    /// How many wait before the engine stops the stream. A few more can come.
    const window = 16;

    file: File,
    allocator: std.mem.Allocator,
    waiting: Waiting,
    mutex: Io.Mutex = .init,
    arrived: Io.Condition = .init,
    queue: std.Deque(Completion),
    /// The one that the caller of `next` still uses.
    current: ?Completion = null,
    operation: ?u64 = null,
    taken: u32 = 0,
    /// Whether an item was lost because there was no memory for it.
    lost: bool = false,
    abandoned: bool = false,
    ended: bool = false,
    /// Why it ended, until `next` has told it.
    why: ?Failure = null,

    fn start(items: *Items, io: Io, allocator: std.mem.Allocator, file: File, comptime name: []const u8) Outcome(void) {
        const queue = std.Deque(Completion).initCapacity(allocator, 2 * window) catch
            return .{ .failed = .{ .kind = .out_of_memory } };
        items.* = .{
            .file = file,
            .allocator = allocator,
            .waiting = .{ .items = items },
            .queue = queue,
        };
        const engine = file.engine;
        {
            engine.mutex.lockUncancelable(io);
            defer engine.mutex.unlock(io);
            engine.waiting.append(&items.waiting.node);
        }
        const args = .{ file.number, @as(u32, window) };
        switch (engine.native.start(name, args, native_api.tagOf(&items.waiting))) {
            .completed => |operation| {
                items.mutex.lockUncancelable(io);
                defer items.mutex.unlock(io);
                items.operation = operation;
                if (items.lost) _ = engine.native.cancel(operation);
                return .{ .completed = {} };
            },
            .failed => |refused| {
                if (!engine.take(io, &items.waiting)) items.waiting.ended.waitUncancelable(io);
                items.queue.deinit(allocator);
                items.* = undefined;
                return .{ .failed = refused };
            },
        }
    }

    fn give(items: *Items, io: Io, completion: Completion) void {
        var item = completion;
        if (item.more == 0) {
            const why = native_api.why(&item);
            native_api.release(&item);
            return items.end(io, why);
        }
        items.mutex.lockUncancelable(io);
        defer items.mutex.unlock(io);
        if (!items.abandoned and !items.lost) {
            if (items.queue.pushBack(items.allocator, item)) |_| {
                return items.arrived.signal(io);
            } else |_| {
                items.lost = true;
                // Without a number yet, `start` does this.
                if (items.operation) |operation| _ = items.file.engine.native.cancel(operation);
            }
        }
        items.file.engine.native.abandon(&item);
    }

    fn end(items: *Items, io: Io, why: ?Failure) void {
        items.mutex.lockUncancelable(io);
        defer items.mutex.unlock(io);
        items.ended = true;
        items.why = if (items.lost) .{ .kind = .out_of_memory, .effect = .uncertain } else why;
        items.arrived.broadcast(io);
    }

    /// Null is the end. The item lives until the next call.
    fn next(items: *Items, io: Io) Io.Cancelable!Outcome(?*const Completion) {
        const engine = items.file.engine;
        try items.mutex.lock(io);
        defer items.mutex.unlock(io);
        while (items.queue.len == 0 and !items.ended) try items.arrived.wait(io, &items.mutex);
        if (items.current) |*last| native_api.release(last);
        items.current = items.queue.popFront();
        if (items.current == null) {
            defer items.why = null;
            return if (items.why) |why| .{ .failed = why } else .{ .completed = null };
        }
        items.taken += 1;
        if (items.taken == window / 2) {
            items.taken = 0;
            // It fails if the stream has ended, and then it needs none.
            if (items.operation) |operation| _ = engine.native.streamCredit(operation, window / 2);
        }
        return .{ .completed = &items.current.? };
    }

    fn deinit(items: *Items, io: Io) void {
        const native = items.file.engine.native;
        {
            items.mutex.lockUncancelable(io);
            defer items.mutex.unlock(io);
            items.abandoned = true;
            if (items.current) |*last| native_api.release(last);
            while (items.queue.popFront()) |item| {
                var dropped = item;
                native.abandon(&dropped);
            }
            // It fails if the operation has ended.
            if (!items.ended) _ = native.cancel(items.operation.?);
        }
        items.waiting.ended.waitUncancelable(io);
        items.queue.deinit(items.allocator);
        items.* = undefined;
    }
};

/// One operation that gives many items, in the order in which they arrived. It must not move while
/// it runs. The fields are private.
///
/// A task that takes no items stops the operation for a while, so few wait in memory. The allocator
/// has the list of those that wait, and other threads use it too. Call `deinit` before the engine's.
pub fn Stream(comptime Item: type) type {
    return struct {
        items: Items,

        /// Waits for an item. Null is the end, after a failure too. Bytes live until the next call.
        /// Canceling the task leaves the stream as it is, and loses no item.
        pub fn next(stream: *@This(), io: Io) Io.Cancelable!Outcome(?Item) {
            const completion = switch (try stream.items.next(io)) {
                .failed => |failed| return .{ .failed = failed },
                .completed => |item| item orelse return .{ .completed = null },
            };
            return .{ .completed = switch (Item) {
                Socket => .{ .file = .{ .engine = stream.items.file.engine, .number = completion.value } },
                []const u8 => native_api.bytes(completion),
                else => comptime unreachable,
            } };
        }

        /// Ends the operation and waits for that. Items that nobody took are lost, and sockets among
        /// them are closed.
        pub fn deinit(stream: *@This(), io: Io) void {
            stream.items.deinit(io);
        }
    };
}

/// A socket. `file` reads, writes and closes it too.
pub const Socket = struct {
    file: File,

    pub const Mode = enum(u32) { stream = 1, datagram = 2, sequenced = 3 };

    pub const Options = packed struct(u7) {
        /// Send small amounts at once.
        no_delay: bool = false,
        keep_alive: bool = false,
        broadcast: bool = false,
        /// Allow binding to an address that old connections still use.
        reuse_address: bool = false,
        /// Let several sockets listen on one port. Not with `reuse_address`.
        share_port: bool = false,
        ipv6_only: bool = false,
        /// Take IPv4 on an IPv6 socket too. Not with `ipv6_only`.
        dual_stack: bool = false,
    };

    pub const Direction = enum(u32) { receive = 1, send = 2, both = 3 };

    /// Creates a socket. A canceled call closes it if it existed by then.
    pub fn open(engine: *Engine, io: Io, family: Address.Family, mode: Mode, options: Options) Io.Cancelable!Outcome(Socket) {
        const args = .{ @backingInt(family), @backingInt(mode), @as(u7, @bitCast(options)) };
        return opened(try engine.openWith(io, "socket", args));
    }

    fn opened(result: Outcome(File)) Outcome(Socket) {
        return switch (result) {
            .failed => |failed| .{ .failed = failed },
            .completed => |file| .{ .completed = .{ .file = file } },
        };
    }

    /// Closes the socket. `error.Busy` means that an operation still uses it.
    pub fn close(socket: Socket) Error!void {
        return socket.file.close();
    }

    /// Gives the socket its own address. Port 0 takes a free one, which `localAddress` tells.
    pub fn bind(socket: Socket, io: Io, address: Address) Io.Cancelable!Outcome(void) {
        const raw = address.toNative();
        return socket.file.engine.do(io, "bind", .{ socket.file.number, &raw });
    }

    /// Lets the socket take connections, of which at most `backlog` wait. The socket must have no
    /// other operation, and takes none until this returns: `error.Busy`.
    pub fn listen(socket: Socket, io: Io, backlog: u32) Io.Cancelable!Outcome(void) {
        return socket.file.engine.do(io, "listen", .{ socket.file.number, backlog });
    }

    /// Takes a connection. A canceled call closes it if it was there by then.
    pub fn accept(socket: Socket, io: Io) Io.Cancelable!Outcome(Socket) {
        return opened(try socket.file.engine.openWith(io, "accept", .{socket.file.number}));
    }

    /// Takes connections with one operation. It fails with `error.Busy` once no further file fits
    /// into the engine.
    pub fn acceptStream(socket: Socket, io: Io, allocator: std.mem.Allocator, stream: *Stream(Socket)) Outcome(void) {
        return stream.items.start(io, allocator, socket.file, "accept_stream");
    }

    /// Receives with one operation until the peer ends. Each item has bytes, or one datagram. It
    /// needs `Engine.Config.stream_buffers`.
    pub fn receiveStream(socket: Socket, io: Io, allocator: std.mem.Allocator, stream: *Stream([]const u8)) Outcome(void) {
        return stream.items.start(io, allocator, socket.file, "receive_stream");
    }

    /// Connects the socket. Close the socket after a failure or a cancelation: its state is unknown.
    /// The path of a Unix-domain socket needs the quirk `unix_path_connect_may_block`.
    pub fn connect(socket: Socket, io: Io, address: Address) Io.Cancelable!Outcome(void) {
        const raw = address.toNative();
        return socket.file.engine.do(io, "connect", .{ socket.file.number, &raw });
    }

    /// Receives into `buffer`, and returns how many bytes. 0 means that the peer of a stream ended
    /// sending.
    pub fn receive(socket: Socket, io: Io, buffer: []u8) Io.Cancelable!Outcome(usize) {
        const engine = socket.file.engine;
        const args = .{ socket.file.number, buffer.len };
        return Engine.fill(try engine.run(io, Native.start, .{ engine.native, "receive", args }), buffer);
    }

    /// Sends `data`, and returns how many bytes went out. macOS refuses it: use `file.write`.
    pub fn send(socket: Socket, io: Io, data: []const u8) Io.Cancelable!Outcome(usize) {
        const engine = socket.file.engine;
        const args = .{ socket.file.number, data.ptr, data.len };
        return File.transferred(try engine.run(io, Native.start, .{ engine.native, "send", args }));
    }

    /// As `send`, but the kernel reads the library's copy in place, and this returns once it has let go
    /// of that. It needs io_uring, or the quirk `copy_zero_copy_send`, which allows an ordinary send.
    pub fn sendZeroCopy(socket: Socket, io: Io, data: []const u8) Io.Cancelable!Outcome(usize) {
        const engine = socket.file.engine;
        const args = .{ socket.file.number, data.ptr, data.len };
        return File.transferred(try engine.run(io, Native.start, .{ engine.native, "send_zero_copy", args }));
    }

    /// Sends one datagram to an IPv4 or IPv6 address, or to the peer of a connected socket.
    pub fn sendTo(socket: Socket, io: Io, data: []const u8, to: ?Address) Io.Cancelable!Outcome(void) {
        const raw: native_api.Address = if (to) |address| address.toNative() else undefined;
        const target: ?*const native_api.Address = if (to == null) null else &raw;
        return socket.file.engine.do(io, "send_to", .{ socket.file.number, data.ptr, data.len, target });
    }

    /// As `sendTo`, but without the copy of the kernel, as for `sendZeroCopy`.
    pub fn sendToZeroCopy(socket: Socket, io: Io, data: []const u8, to: ?Address) Io.Cancelable!Outcome(void) {
        const raw: native_api.Address = if (to) |address| address.toNative() else undefined;
        const target: ?*const native_api.Address = if (to == null) null else &raw;
        return socket.file.engine.do(io, "send_to_zero_copy", .{ socket.file.number, data.ptr, data.len, target });
    }

    /// How to send a datagram. A system without one of them refuses it.
    pub const SendDetails = struct {
        /// The address of this machine to send from, with port 0. On FreeBSD the socket must be bound to
        /// a port of the unspecified address.
        source: ?Address = null,
        /// The index of the interface to use, or 0. For IPv4 not on FreeBSD.
        interface: u32 = 0,
        /// Not 0 if the system cuts the data into datagrams of this size. Linux.
        segment_size: u16 = 0,
        /// When to send it, in nanoseconds of the clock that `Option.transmit_clock` chose, or 0. Linux.
        transmit_time: u64 = 0,
        /// Send without the copy of the kernel, as for `sendZeroCopy`.
        zero_copy: bool = false,
    };

    /// Sends one datagram as `sendTo` does, with details.
    pub fn sendMessage(socket: Socket, io: Io, data: []const u8, to: ?Address, details: SendDetails) Io.Cancelable!Outcome(void) {
        const raw: native_api.Address = if (to) |address| address.toNative() else undefined;
        const target: ?*const native_api.Address = if (to == null) null else &raw;
        var how = std.mem.zeroes(native_api.SendDetails);
        how.transmit_time = details.transmit_time;
        how.flags = @intFromBool(details.zero_copy);
        how.segment_size = details.segment_size;
        how.network_interface = details.interface;
        if (details.source) |source| how.source = source.toNative();
        const pointer: *const native_api.SendDetails = &how;
        return socket.file.engine.do(io, "send_message", .{ socket.file.number, data.ptr, data.len, target, pointer });
    }

    pub const TransmitReport = struct {
        pub const Stage = enum(u32) {
            /// It entered the packet scheduler.
            scheduled = 1,
            /// The driver of the device got it.
            sent = 2,
            /// The peer acknowledged it. TCP.
            acknowledged = 3,
        };

        /// Counts the sends of the socket from 0 on.
        id: u32,
        stage: Stage,
        /// Nanoseconds since 1970.
        time: u64,
    };

    /// Waits for the time at which a datagram was sent, which `Option.transmit_reports` turns on. It is
    /// null for an error of the socket instead. Linux.
    pub fn receiveTransmitReport(socket: Socket, io: Io) Io.Cancelable!Outcome(?TransmitReport) {
        const engine = socket.file.engine;
        switch (try engine.run(io, Native.start, .{ engine.native, "receive_transmit_report", .{socket.file.number} })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                const found = native_api.datagramOf(&completion) orelse return .{ .completed = null };
                const stage = std.enums.fromInt(TransmitReport.Stage, found.transmit_stage) orelse
                    return .{ .completed = null };
                return .{ .completed = .{ .id = found.transmit_id, .stage = stage, .time = found.timestamp } };
            },
        }
    }

    /// What a socket reports of a datagram, if its options turned it on.
    pub const DatagramDetails = struct {
        /// When the system received it, in nanoseconds since 1970.
        timestamp: ?u64 = null,
        /// The TTL of IPv4 or the hop limit of IPv6.
        hop_limit: ?u32 = null,
        /// The type of service of IPv4 or the traffic class of IPv6.
        traffic_class: ?u32 = null,
        /// The address to which it was sent, with port 0.
        destination: ?Address = null,
        /// The index of the interface where it arrived, or 0.
        interface: u32 = 0,
        /// Not 0 if the data is several datagrams, each of this size but the last, which may be shorter.
        segment_size: u32 = 0,
        /// The system had more details than there was room for.
        incomplete: bool = false,
        /// It is lost where one datagram ends and the next one begins.
        undivided: bool = false,

        fn fromNative(raw: native_api.Datagram) DatagramDetails {
            return .{
                .timestamp = if (raw.known & 1 != 0) raw.timestamp else null,
                .hop_limit = if (raw.known & 2 != 0) raw.hop_limit else null,
                .traffic_class = if (raw.known & 4 != 0) raw.traffic_class else null,
                .destination = if (raw.known & 8 != 0) Address.fromNative(raw.destination) catch null else null,
                .interface = raw.network_interface,
                .segment_size = raw.segment_size,
                .incomplete = raw.known & 32 != 0,
                .undivided = raw.known & 64 != 0,
            };
        }
    };

    pub const Received = struct {
        len: usize,
        /// The sender, if the system told.
        from: ?Address,
        /// The datagram was longer. The rest is gone.
        truncated: bool,
        /// What else the socket reports.
        details: DatagramDetails = .{},
    };

    /// Receives one datagram into `buffer`, which is not empty.
    pub fn receiveFrom(socket: Socket, io: Io, buffer: []u8) Io.Cancelable!Outcome(Received) {
        const engine = socket.file.engine;
        const args = .{ socket.file.number, buffer.len };
        switch (try engine.run(io, Native.start, .{ engine.native, "receive_from", args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                const data = native_api.bytes(&completion);
                @memcpy(buffer[0..data.len], data);
                const raw = native_api.addressOf(&completion, 0);
                return .{ .completed = .{
                    .len = data.len,
                    .from = if (raw) |from| Address.fromNative(from) catch null else null,
                    .truncated = completion.value != 0,
                    .details = if (native_api.datagramOf(&completion)) |found| .fromNative(found) else .{},
                } };
            },
        }
    }

    /// The most files of one message.
    pub const max_files = native_api.max_parts;

    /// Sends copies of 1 to `max_files` open files and a byte over a connected Unix-domain socket. The
    /// files stay open here. Both sides then share the position of a file, and whether a socket or
    /// pipe waits. Windows refuses it.
    pub fn sendFiles(socket: Socket, io: Io, marker: u8, files: []const File) Io.Cancelable!Outcome(void) {
        var numbers: [max_files]u64 = undefined;
        if (files.len > numbers.len) return .{ .failed = .{ .kind = .invalid_input } };
        for (files, numbers[0..files.len]) |file, *number| number.* = file.number;
        // It takes the numbers before it returns.
        const list: [*]const u64 = &numbers;
        return socket.file.engine.do(io, "send_files", .{ socket.file.number, marker, list, files.len });
    }

    pub const ReceivedFiles = struct {
        /// The byte that came with them.
        marker: u8,
        /// Close each. One that is a socket works as `Socket{ .file = file }`.
        files: []File,
    };

    /// Receives one byte and the files that were sent with it into `buffer`, which has room for 1 to
    /// `max_files`. Null is the end of the connection.
    ///
    /// The engine needs room for as many files as `buffer`. If more come, all are closed:
    /// `error.LimitReached`. macOS needs the quirk `recv_handles_late_cloexec`. Windows refuses it.
    pub fn receiveFiles(socket: Socket, io: Io, buffer: []File) Io.Cancelable!Outcome(?ReceivedFiles) {
        const engine = socket.file.engine;
        const args = .{ socket.file.number, buffer.len };
        switch (try engine.run(io, Native.start, .{ engine.native, "receive_files", args })) {
            .failed => |failed| return .{ .failed = failed },
            .completed => |ended| {
                var completion = ended;
                defer native_api.release(&completion);
                if (completion.transferred == 0) return .{ .completed = null };
                var len: usize = 0;
                while (native_api.fileOf(&completion, len)) |number| : (len += 1)
                    buffer[len] = .{ .engine = engine, .number = number };
                return .{ .completed = .{ .marker = @truncate(completion.value), .files = buffer[0..len] } };
            },
        }
    }

    /// An option of a stream socket. A system refuses one that it does not have.
    pub const Option = enum(u32) {
        /// Send small amounts at once: 0 or 1.
        no_delay = 1,
        /// Probe an idle connection: 0 or 1.
        keep_alive = 2,
        /// 0 makes closing reset the connection, and `linger_off` undoes that. Other values are
        /// refused.
        linger = 3,
        receive_buffer = 4,
        send_buffer = 5,
        /// The time to live of IPv4 packets.
        ttl = 6,
        /// The hop limit of IPv6 packets.
        hop_limit = 7,
        /// Of IPv4 packets.
        type_of_service = 8,
        /// Of IPv6 packets.
        traffic_class = 9,
        /// The unsent bytes below which the socket is ready to write. Linux and Apple systems.
        not_sent_low = 10,
        /// The bytes that make the socket ready to read, at least 1. Not on Windows.
        receive_low = 11,
        /// The largest segment in bytes, at least 1. Not on Windows. Apple systems want a connected
        /// socket.
        max_segment = 12,
        /// The segments received before an acknowledgement. Windows, where version 11 takes only 1.
        ack_frequency = 13,
        /// Probe an idle connection: the milliseconds before the first probe, shifted left by 32
        /// bits, plus those between probes. Windows.
        keep_alive_times = 14,
        /// The nanoseconds for which a receive polls the queue of the device. Linux.
        busy_poll = 15,
        /// Prefer polling to interrupts: 0 or 1. Linux.
        prefer_busy_poll = 16,
        /// The packets of one poll. Linux.
        busy_poll_budget = 17,
        /// The highest rate for sending in bytes per second, where 0xffffffff is no limit. Linux.
        max_pacing_rate = 18,
        /// The mark for routing. Linux.
        mark = 19,
        /// The priority in queues. Linux.
        priority = 20,
        /// Acknowledge at once: 0 or 1. The system may turn it off again. Linux.
        quick_ack = 21,
        /// The nanoseconds for which sent data may stay unacknowledged. 0 restores the default.
        /// Linux.
        user_timeout = 22,
        /// Retransmit thin streams at a constant interval: 0 or 1. Linux.
        thin_linear_timeouts = 23,
        /// Hold back partial segments: 0 or 1. 0 sends them. Linux.
        cork = 24,
        /// Hold back partial segments: 0 or 1. Apple systems.
        no_push = 25,
        /// The nanoseconds after which connecting fails, in whole seconds. 0 restores the default.
        /// Apple systems.
        connect_timeout = 26,
        /// What the traffic is for, a number of `ServiceType`. Apple systems.
        service_type = 27,
        /// A number that the firewall can match. FreeBSD.
        user_cookie = 28,
        /// The size of the buffer of a VM socket. Linux.
        vsock_buffer = 29,
        /// The smallest buffer of a VM socket. Linux.
        vsock_buffer_min = 30,
        /// The largest buffer of a VM socket. Linux.
        vsock_buffer_max = 31,
        /// The nanoseconds for which connecting a VM socket waits. 0 restores the default. Linux.
        vsock_connect_timeout = 32,
        // The rest is only for a new socket, as a `Setting`.
        /// The nanoseconds before the first probe of an idle connection, rounded up to a second. It
        /// turns probes on, as do the next two.
        keep_alive_idle = 33,
        /// The nanoseconds between probes, rounded up to a second.
        keep_alive_interval = 34,
        /// The probes without an answer that end a connection, at least 1.
        keep_alive_count = 35,
        /// Send data with the first packet of a connection: 0 or 1.
        fast_open = 36,
        /// The bytes of each datagram that the system cuts a larger send into, from 1 to 65535.
        /// Linux.
        segment_size = 37,
        /// Give this machine its own IPv4 multicast datagrams: 0 or 1.
        multicast_loop = 38,
        /// Give this machine its own IPv6 multicast datagrams: 0 or 1.
        multicast_loop_ipv6 = 39,
        /// The TTL of IPv4 multicast datagrams, up to 255.
        multicast_ttl = 40,
        /// The hop limit of IPv6 multicast datagrams, up to 255.
        multicast_hops = 41,
        /// The interface that sends IPv4 multicast datagrams, as one of its addresses: 0x7f000001
        /// is 127.0.0.1.
        multicast_interface = 42,
        /// The interface that sends IPv6 multicast datagrams, as its index.
        multicast_interface_ipv6 = 43,
        /// The nanoseconds for which a connection waits for data before it is accepted, rounded up
        /// to a second. Linux, FreeBSD and DragonFly, of which only Linux uses the time.
        defer_accept = 44,
        /// Allow binding to an address that this machine does not have: 0 or 1. Some Unix systems.
        free_bind = 45,
        /// Take connections for addresses of others: 0 or 1. Some Unix systems, with a privilege.
        transparent = 46,
        /// Use the timestamps of TCP: 0 or 1. Windows.
        tcp_timestamps = 47,
        /// The processor that handles the connection: its number, plus its group shifted left by 32
        /// bits, plus the NUMA node shifted left by 16 bits. Windows.
        processor = 48,
        /// End a connection attempt at the first ICMP error: 0 or 1. Windows.
        fail_on_icmp_error = 49,
        /// Take a random free port: 0 or 1. Windows and Apple systems.
        random_port = 50,
        /// Take the local port as late as possible, so that connections can share it: 0 or 1.
        /// Windows.
        reuse_unicast_port = 51,
        /// Take free ports for each local address and not for all of them: 0 or 1. Windows.
        port_scalability = 52,
        /// Prefer this socket, among those that share its port, for packets that this processor
        /// received. Linux.
        incoming_cpu = 53,
        /// The routing table. FreeBSD.
        routing_table = 54,
        /// Use only the interface with this index. Apple systems.
        bound_interface = 55,
        /// Let other processes of the same user share the port: 0 or 1. Apple systems.
        share_with_user = 56,
        /// Give several datagrams of one sender at once: 0 or 1. The segment size of the details
        /// then divides them. Linux.
        coalesce = 57,
        /// Report the TTL or the hop limit of each datagram: 0 or 1.
        report_hop_limit = 58,
        /// Report the type of service or the traffic class of each datagram: 0 or 1.
        report_traffic_class = 59,
        /// Report when the system received each datagram: 0 or 1.
        report_timestamp = 60,
        /// Report the address and the interface where each datagram arrived: 0 or 1. Unix systems.
        report_destination = 61,
        /// Report when each datagram was sent: 0 or 1. Linux.
        transmit_reports = 62,
        /// Take a time to send with each datagram: 1 for the time of day, 2 for the monotonic
        /// clock, 3 for the time since the start of the machine or 4 for TAI, plus 16 if it is the
        /// latest time, and 32 to report a missed one as an error of the socket. Linux.
        transmit_clock = 63,
    };

    /// The values of `Option.service_type`.
    pub const ServiceType = enum(u64) {
        /// Ordinary traffic, the default.
        best_effort = 0,
        /// Transfers that nobody waits for.
        background = 1,
        /// Call signalling.
        signaling = 2,
        /// Video of a call.
        interactive_video = 3,
        /// Voice of a call.
        interactive_voice = 4,
        /// Audio and video that reacts to the user.
        responsive_media = 5,
        /// Audio and video that is streamed ahead.
        streaming_media = 6,
        /// Operation and management of networks.
        management = 7,
        /// Data that a user waits for.
        responsive_data = 8,
    };

    /// An option of an IPv4 or IPv6 stream socket whose value is a name.
    pub const NameOption = enum(u32) {
        /// The algorithm for congestion control. Linux and FreeBSD.
        congestion = 1,
        /// The TCP stack. FreeBSD.
        tcp_stack = 2,
        /// The name of the only network interface to use, up to 15 bytes. Linux, for a new socket
        /// only.
        device = 3,
    };

    /// An option of a new socket.
    pub const Setting = union(enum) {
        number: struct { Option, u64 },
        name: struct { NameOption, []const u8 },
        /// Join a multicast group. `address` has 4 or 16 bytes. `interface` is 0 for one that the
        /// system takes, else for IPv4 an address of it as a number, 0x7f000001 for 127.0.0.1, and
        /// for IPv6 its index.
        multicast_group: struct { address: []const u8, interface: u32 = 0 },

        fn toNative(setting: Setting) native_api.SocketOption {
            return switch (setting) {
                .number => |it| .{ .option = @backingInt(it[0]), .value = it[1] },
                .name => |it| .{ .option = @backingInt(it[0]), .bytes = it[1].ptr, .len = it[1].len },
                .multicast_group => |group| .{
                    .option = 4,
                    .value = group.interface,
                    .bytes = group.address.ptr,
                    .len = group.address.len,
                },
            };
        }
    };

    /// Creates a socket with settings, each of which may occur once. They are set before anything
    /// else can use the socket, and if one fails there is none.
    pub fn openWithSettings(
        engine: *Engine,
        io: Io,
        family: Address.Family,
        mode: Mode,
        options: Options,
        settings: []const Setting,
    ) Io.Cancelable!Outcome(Socket) {
        // More than there are options would repeat one.
        var list: [@typeInfo(Option).@"enum".field_names.len + 3]native_api.SocketOption = undefined;
        if (settings.len > list.len) return .{ .failed = .{ .kind = .invalid_input } };
        for (settings, list[0..settings.len]) |setting, *entry| entry.* = setting.toNative();
        const flags = @as(u7, @bitCast(options));
        const args = .{ @backingInt(family), @backingInt(mode), flags, &list, settings.len };
        return opened(try engine.openWith(io, "socket_with_options", args));
    }

    /// The system sends what is left after closing.
    pub const linger_off: u64 = std.math.maxInt(u64);

    pub fn setOptionName(socket: Socket, io: Io, option: NameOption, name: []const u8) Io.Cancelable!Outcome(void) {
        return socket.file.engine.do(io, "set_option_name", .{ socket.file.number, @backingInt(option), name.ptr, name.len });
    }

    pub fn setOption(socket: Socket, io: Io, option: Option, value: u64) Io.Cancelable!Outcome(void) {
        return socket.file.engine.do(io, "set_option", .{ socket.file.number, @backingInt(option), value });
    }

    /// Ends one or both directions of the connection.
    pub fn shutdown(socket: Socket, io: Io, direction: Direction) Io.Cancelable!Outcome(void) {
        return socket.file.engine.do(io, "shutdown", .{ socket.file.number, @backingInt(direction) });
    }

    /// The address of the socket.
    pub fn localAddress(socket: Socket) Error!Address {
        return .fromNative(try socket.file.engine.native.socketAddress(socket.file.number, 0).get());
    }

    /// The address of the peer. `error.NotConnected` means that there is none.
    pub fn peerAddress(socket: Socket) Error!Address {
        return .fromNative(try socket.file.engine.native.socketAddress(socket.file.number, 1).get());
    }
};

/// What can happen to a file or directory.
pub const Changes = packed struct(u7) {
    /// A name of the file was removed. It may have others.
    delete: bool = false,
    /// The contents changed, or the entries of a directory.
    write: bool = false,
    /// A write made the file longer.
    extend: bool = false,
    /// The attributes changed, or the size by truncation.
    attributes: bool = false,
    /// The file got another name.
    link: bool = false,
    /// The file was renamed.
    rename: bool = false,
    /// The file system was unmounted. This ends each watch.
    revoke: bool = false,
};

/// What can happen on a serial line.
pub const LineEvents = packed struct(u9) {
    /// A byte arrived. Windows only.
    input: bool = false,
    _reserved: u1 = 0,
    /// The last byte to send left the buffer. Windows only.
    output_empty: bool = false,
    /// Clear to send changed.
    cts: bool = false,
    /// Data set ready changed.
    dsr: bool = false,
    /// Carrier detect changed.
    carrier: bool = false,
    /// The peer sent a break. Windows only.
    @"break": bool = false,
    /// A byte arrived broken or was lost. Windows only.
    @"error": bool = false,
    /// The line rang, or stopped to.
    ring: bool = false,
};

/// What a serial line has not given or sent yet.
pub const SerialQueues = packed struct(u2) {
    /// Bytes that came and were not read.
    received: bool = false,
    /// Bytes that were written and not sent.
    unsent: bool = false,
};

/// A kind of transfer with an I2C device.
pub const SmbusTransfer = enum(u32) {
    /// Only the address, with the read bit.
    quick_read = 0,
    /// Only the address, with the write bit.
    quick_write = 1,
    /// Read a byte without a command.
    receive_byte = 2,
    /// Write a byte without a command.
    send_byte = 3,
    /// Read the byte at a command.
    read_byte = 4,
    /// Write a byte at a command.
    write_byte = 5,
    /// Read the word at a command.
    read_word = 6,
    /// Write a word at a command.
    write_word = 7,
};

/// How a serial line sends and receives.
pub const SerialSettings = struct {
    /// Bits per second.
    baud: u32,
    /// 5 to 8.
    data_bits: u32 = 8,
    parity: Parity = .none,
    /// 1 or 2.
    stop_bits: u32 = 1,
    flow: Flow = .none,

    /// The parity bit.
    pub const Parity = enum(u32) { none, even, odd };

    /// How the ends stop each other: not at all, by the RTS and CTS lines, or by the characters XON and
    /// XOFF.
    pub const Flow = enum(u32) { none, hardware, software };
};

/// A number that operations wait on. It belongs to no engine: any thread may use it, and the operations
/// of several engines may wait on it.
pub const Word = struct {
    native: native_api.Word,

    /// Release it with `deinit`.
    pub fn init(value: u32) Error!Word {
        return .{ .native = try native_api.Word.init(value).get() };
    }

    /// No other thread may use the word any more. Waits for it go on, but nobody can wake them.
    pub fn deinit(word: Word) void {
        word.native.deinit();
    }

    /// The caller sees all that another thread did before it stored the value.
    pub fn load(word: Word) u32 {
        return word.native.load();
    }

    /// Changes the value. This wakes nobody: call `Engine.wakeWord` after it.
    pub fn store(word: Word, value: u32) void {
        word.native.store(value);
    }

    /// Adds in one step, and returns what the value was before. After the largest number comes 0.
    pub fn add(word: Word, number: u32) u32 {
        return word.native.add(number);
    }
};

/// What a file is ready for.
pub const Ready = packed struct(u5) {
    read: bool = false,
    priority: bool = false,
    write: bool = false,
    /// Only in results.
    @"error": bool = false,
    /// The other end hung up. Only in results.
    hang_up: bool = false,
};
