//! The only file that calls the C API or casts pointers.

const std = @import("std");
const c = @import("c");
const failure = @import("failure.zig");
const Failure = failure.Failure;
const Outcome = failure.Outcome;

pub const Address = c.charon_address;
pub const SocketOption = c.charon_socket_option;
pub const Completion = c.charon_completion;
pub const Command = c.charon_command;
pub const Serial = c.charon_serial;
pub const current_position: u64 = std.math.maxInt(u64);

fn failed(status: c.charon_error) ?Failure {
    if (status.kind == c.CHARON_ERROR_NONE) return null;
    return .{ .kind = @fromBackingInt(@intCast(status.kind)), .os_code = status.os_code };
}

fn outcome(status: c.charon_error, value: anytype) Outcome(@TypeOf(value)) {
    return if (failed(status)) |refused| .{ .failed = refused } else .{ .completed = value };
}

/// The most parts of one vectored operation.
pub const max_parts: usize = c.CHARON_MAX_PARTS;

fn block(data: []const u8) c.charon_part {
    return .{ .data = data.ptr, .len = data.len };
}

/// What to compute with, for `Native.start`.
pub const Input = struct {
    der: bool = false,
    number: u64 = 0,
    data: []const u8 = "",
    key: []const u8 = "",
    nonce: []const u8 = "",
    associated: []const u8 = "",
    info: []const u8 = "",
    signature: []const u8 = "",

    pub fn raw(input: Input, algorithm: u32) c.charon_input {
        return .{
            .algorithm = algorithm,
            .key_format = if (input.der) c.CHARON_KEY_DER else 0,
            .number = input.number,
            .data = block(input.data),
            .key = block(input.key),
            .nonce = block(input.nonce),
            .associated = block(input.associated),
            .info = block(input.info),
            .signature = block(input.signature),
        };
    }
};

/// Any thread may call these functions, except `free`.
pub const Native = struct {
    raw: *c.charon_engine,

    /// Sets the size of the settings.
    pub fn init(settings: c.charon_config) Outcome(Native) {
        if (c.charon_abi_version() != c.CHARON_ABI_VERSION)
            return .{ .failed = .{ .kind = .unsupported } };
        var config = settings;
        config.size = @sizeOf(c.charon_config);
        var raw: ?*c.charon_engine = null;
        const status = c.charon_engine_new(&config, &raw);
        if (failed(status)) |refused| return .{ .failed = refused };
        return .{ .completed = .{ .raw = raw orelse return .{ .failed = .{ .kind = .other } } } };
    }

    pub fn shutdown(native: Native) ?Failure {
        return failed(c.charon_engine_shutdown(native.raw));
    }

    /// Nothing may use the engine any more.
    pub fn free(native: Native) void {
        var raw: ?*c.charon_engine = native.raw;
        c.charon_engine_free(&raw);
    }

    pub fn supports(native: Native, name: []const u8) Outcome(bool) {
        var yes: u8 = 0;
        const status = c.charon_engine_supports(native.raw, name.ptr, name.len, &yes);
        return outcome(status, yes != 0);
    }

    pub fn close(native: Native, file: u64) ?Failure {
        return failed(c.charon_file_close(native.raw, file));
    }

    pub fn read(native: Native, file: u64, offset: u64, len: usize, tag: u64) Outcome(u64) {
        var operation: u64 = 0;
        const status = c.charon_read(native.raw, file, offset, len, tag, &operation);
        return outcome(status, operation);
    }

    /// The library copies `data` before this returns.
    pub fn write(native: Native, file: u64, offset: u64, data: []const u8, tag: u64) Outcome(u64) {
        var operation: u64 = 0;
        const status = c.charon_write(native.raw, file, offset, data.ptr, data.len, tag, &operation);
        return outcome(status, operation);
    }

    pub fn readVectored(native: Native, file: u64, offset: u64, buffers: []const []u8, tag: u64) Outcome(u64) {
        var lens: [max_parts]usize = undefined;
        if (buffers.len > lens.len) return .{ .failed = .{ .kind = .invalid_input } };
        for (buffers, lens[0..buffers.len]) |buffer, *len| len.* = buffer.len;
        var operation: u64 = 0;
        const status = c.charon_read_vectored(native.raw, file, offset, &lens, buffers.len, tag, &operation);
        return outcome(status, operation);
    }

    /// The library copies the data before this returns.
    pub fn writeVectored(native: Native, file: u64, offset: u64, data: []const []const u8, tag: u64) Outcome(u64) {
        var parts: [max_parts]c.charon_part = undefined;
        if (data.len > parts.len) return .{ .failed = .{ .kind = .invalid_input } };
        for (data, parts[0..data.len]) |from, *to| to.* = .{ .data = from.ptr, .len = from.len };
        var operation: u64 = 0;
        const status = c.charon_write_vectored(native.raw, file, offset, &parts, data.len, tag, &operation);
        return outcome(status, operation);
    }

    /// All 0 for a file that is not open for direct I/O.
    pub fn directAlignment(native: Native, file: u64) Outcome(c.charon_alignment) {
        var alignment: c.charon_alignment = undefined;
        const status = c.charon_direct_alignment(native.raw, file, &alignment);
        return outcome(status, alignment);
    }

    pub fn socketAddress(native: Native, socket: u64, peer: u32) Outcome(Address) {
        var address: Address = undefined;
        const status = c.charon_socket_address(native.raw, socket, peer, &address);
        return outcome(status, address);
    }

    pub fn sleep(native: Native, nanoseconds: u64, tag: u64) Outcome(u64) {
        var operation: u64 = 0;
        const status = c.charon_sleep(native.raw, nanoseconds, tag, &operation);
        return outcome(status, operation);
    }

    /// Starts an operation of the C API by its name without `charon_`. `args` are what comes after
    /// the engine and before the tag.
    pub fn start(native: Native, comptime name: []const u8, args: anytype, tag: u64) Outcome(u64) {
        var operation: u64 = 0;
        const function = @field(c, "charon_" ++ name);
        const status = @call(.auto, function, .{native.raw} ++ args ++ .{ tag, &operation });
        return outcome(status, operation);
    }

    /// Releases the completion of an operation that did not complete, and closes the file that a
    /// canceled `open` can still have opened.
    pub fn abandon(native: Native, completion: *Completion) void {
        if (completion.value != 0) {
            _ = native.close(completion.value);
            // The other end of a pipe.
            if (completion.second != 0) _ = native.close(completion.second);
        }
        release(completion);
    }

    pub fn signalChild(native: Native, child: u64, signal: u32) ?Failure {
        return failed(c.charon_child_signal(native.raw, child, signal));
    }

    pub fn reserve(native: Native, granule: usize, count: u32, backing: u32) Outcome(u64) {
        var reservation: u64 = 0;
        const status = c.charon_reserve(native.raw, granule, count, backing, &reservation);
        return outcome(status, reservation);
    }

    pub fn pipeServer(native: Native, name: []const u8, flags: u32) Outcome(u64) {
        var file: u64 = 0;
        const status = c.charon_pipe_server(native.raw, name.ptr, name.len, flags, &file);
        return outcome(status, file);
    }

    pub fn releaseChild(native: Native, child: u64) ?Failure {
        return failed(c.charon_child_release(native.raw, child));
    }

    /// Creates a chain, which takes operations like an engine, but starts none.
    pub fn initChain() Outcome(Native) {
        var raw: ?*c.charon_engine = null;
        const status = c.charon_chain_new(&raw);
        if (failed(status)) |refused| return .{ .failed = refused };
        return .{ .completed = .{ .raw = raw.? } };
    }

    /// Starts what the chain has, and writes a number for each.
    pub fn submit(native: Native, chain: Native, operations: []u64) ?Failure {
        return failed(c.charon_chain_submit(native.raw, chain.raw, operations.ptr, operations.len));
    }

    pub fn cancel(native: Native, operation: u64) ?Failure {
        return failed(c.charon_cancel(native.raw, operation));
    }

    /// It fails if the stream has ended.
    pub fn streamCredit(native: Native, operation: u64, items: u32) ?Failure {
        return failed(c.charon_stream_credit(native.raw, operation, items));
    }

    /// Waits for the next completion. Null means that none comes any more. Pass it to `release`.
    pub fn wait(native: Native) ?Completion {
        var completion: Completion = undefined;
        const status = c.charon_wait(native.raw, c.CHARON_FOREVER, &completion);
        return if (failed(status) == null) completion else null;
    }
};

pub const real_time_signal = c.CHARON_SIGNAL_REAL_TIME;

pub fn blockSignals(numbers: [*]const u32, count: usize) ?Failure {
    return failed(c.charon_block_signals(numbers, count));
}

/// The signal that `wait_signal` took.
pub fn signalOf(completion: *const Completion) ?c.charon_signal {
    var found: c.charon_signal = undefined;
    const status = c.charon_completion_signal(completion, &found);
    return if (failed(status) == null) found else null;
}

/// A number that operations wait on. Only the lack of memory can refuse one, and nothing its use.
pub const Word = struct {
    raw: *c.charon_word,

    pub fn init(value: u32) Outcome(Word) {
        var raw: ?*c.charon_word = null;
        const status = c.charon_word_new(value, &raw);
        if (failed(status)) |refused| return .{ .failed = refused };
        return .{ .completed = .{ .raw = raw.? } };
    }

    pub fn deinit(word: Word) void {
        var raw: ?*c.charon_word = word.raw;
        c.charon_word_free(&raw);
    }

    pub fn load(word: Word) u32 {
        var value: u32 = 0;
        _ = c.charon_word_load(word.raw, &value);
        return value;
    }

    pub fn store(word: Word, value: u32) void {
        _ = c.charon_word_store(word.raw, value);
    }

    pub fn add(word: Word, number: u32) u32 {
        var before: u32 = 0;
        _ = c.charon_word_add(word.raw, number, &before);
        return before;
    }
};

pub fn release(completion: *Completion) void {
    c.charon_completion_free(completion);
}

/// Null if it is not of a `stat`.
pub fn metadata(completion: *const Completion) ?c.charon_metadata {
    var found: c.charon_metadata = undefined;
    const status = c.charon_completion_metadata(completion, &found);
    return if (failed(status) == null) found else null;
}

/// The value if the system told it.
pub fn known(found: *const c.charon_metadata, comptime field: []const u8, value: anytype) ?@TypeOf(value) {
    return if (found.known & @field(c, "CHARON_METADATA_" ++ field) != 0) value else null;
}

/// Part `index` of a vectored read. It lives until `release`.
pub fn part(completion: *const Completion, index: usize) []const u8 {
    var len: usize = 0;
    const data = c.charon_completion_part(completion, index, &len);
    return if (len == 0) &.{} else data[0..len];
}

/// Address `index` that `resolve` found, or as number 0 the sender of a datagram.
pub fn addressOf(completion: *const Completion, index: usize) ?Address {
    var found: Address = undefined;
    const status = c.charon_completion_address(completion, index, &found);
    return if (failed(status) == null) found else null;
}

pub const Datagram = c.charon_datagram;
pub const SendDetails = c.charon_send_details;

/// What a socket reports of a datagram, or null for another operation.
pub fn datagramOf(completion: *const Completion) ?Datagram {
    var found: Datagram = undefined;
    const status = c.charon_completion_datagram(completion, &found);
    return if (failed(status) == null) found else null;
}

/// File `index` that `receive_files` brought.
pub fn fileOf(completion: *const Completion, index: usize) ?u64 {
    var found: u64 = 0;
    const status = c.charon_completion_file(completion, index, &found);
    return if (failed(status) == null) found else null;
}

/// The bytes that were read. They live until `release`.
pub fn bytes(completion: *const Completion) []const u8 {
    if (completion.data_len == 0) return &.{};
    return completion.data[0..completion.data_len];
}

/// Null if it completed.
pub fn why(completion: *const Completion) ?Failure {
    if (completion.outcome == c.CHARON_COMPLETED) return null;
    const canceled = completion.outcome == c.CHARON_CANCELED;
    return .{
        .kind = if (canceled) .canceled else @fromBackingInt(@intCast(completion.@"error".kind)),
        .os_code = completion.@"error".os_code,
        .effect = @fromBackingInt(@intCast(completion.effect)),
        .transferred = completion.transferred,
        .lost = completion.lost,
    };
}

/// The tag of an operation is the address of what waits for it.
pub fn tagOf(waiting: anytype) u64 {
    return @intFromPtr(waiting);
}

/// `completion` must be of an operation whose tag came from a `*T` that still waits.
pub fn fromTag(comptime T: type, completion: *const Completion) *T {
    return @ptrFromInt(@as(usize, @intCast(completion.tag)));
}

fn constant(comptime prefix: []const u8, comptime name: []const u8) u32 {
    return comptime value: {
        var upper: [name.len]u8 = undefined;
        break :value @field(c, prefix ++ std.ascii.upperString(&upper, name));
    };
}

fn expectFlags(comptime Flags: type, comptime prefix: []const u8) !void {
    inline for (@typeInfo(Flags).@"struct".field_names) |name| {
        if (comptime std.mem.startsWith(u8, name, "_")) continue;
        var flags: Flags = .{};
        @field(flags, name) = true;
        try std.testing.expectEqual(constant(prefix, name), @as(u32, @as(@typeInfo(Flags).@"struct".backing_integer.?, @bitCast(flags))));
    }
}

fn expectEnum(comptime Enum: type, comptime prefix: []const u8) !void {
    inline for (comptime std.enums.values(Enum)) |value| {
        try std.testing.expectEqual(constant(prefix, @tagName(value)), @backingInt(value));
    }
}

test "the constants match the header" {
    const File = @import("charon.zig").File;
    try expectFlags(File.Mode, "CHARON_OPEN_");
    try expectFlags(File.SyncSteps, "CHARON_SYNC_");
    try expectFlags(File.LockMode, "CHARON_LOCK_");
    try expectEnum(@import("charon.zig").Signal, "CHARON_SIGNAL_");
    try std.testing.expectEqual(1, c.CHARON_SPAWN_INHERIT_ENVIRONMENT);
    try std.testing.expectEqual(1, c.CHARON_WAIT_OBSERVE);
    try expectEnum(File.Allocation, "CHARON_ALLOCATE_");
    try expectEnum(File.Advice, "CHARON_ADVICE_");
    try expectEnum(File.AttributeMode, "CHARON_ATTRIBUTE_");
    try expectEnum(File.Metadata.Kind, "CHARON_KIND_");
    inline for (.{ "Cipher", "Hash", "Mac", "KeyDerivation", "SignatureScheme", "KeyExchange", "Compression", "Checksum" }) |name| {
        try expectEnum(@field(@import("charon.zig"), name), "CHARON_");
    }
    try expectEnum(@import("charon.zig").SealSuite, "CHARON_HPKE_");
    const Socket = @import("charon.zig").Socket;
    try expectEnum(@import("charon.zig").Address.Family, "CHARON_ADDRESS_");
    try expectEnum(Socket.Mode, "CHARON_SOCKET_");
    try expectFlags(Socket.Options, "CHARON_SOCKET_");
    try expectEnum(Socket.Direction, "CHARON_SHUTDOWN_");
    try expectEnum(Socket.Option, "CHARON_OPTION_");
    try std.testing.expectEqual(Socket.linger_off, c.CHARON_LINGER_OFF);
    try expectFlags(@import("charon.zig").Ready, "CHARON_READY_");
    try expectFlags(@import("charon.zig").Changes, "CHARON_CHANGE_");
    try expectFlags(@import("charon.zig").LineEvents, "CHARON_LINE_");
    try expectFlags(@import("charon.zig").SerialQueues, "CHARON_SERIAL_");
    try expectEnum(@import("charon.zig").SmbusTransfer, "CHARON_SMBUS_");
    try expectEnum(@import("charon.zig").SerialSettings.Parity, "CHARON_PARITY_");
    try expectEnum(@import("charon.zig").SerialSettings.Flow, "CHARON_FLOW_");
    try std.testing.expectEqual(current_position, c.CHARON_CURRENT_POSITION);
    try std.testing.expectEqual(@backingInt(failure.Effect.uncertain), c.CHARON_EFFECT_UNCERTAIN);
    @setEvalBranchQuota(100_000);
    comptime var kinds = 0;
    inline for (@typeInfo(c).@"struct".decl_names) |name| {
        const prefix = "CHARON_ERROR_";
        if (comptime !std.mem.startsWith(u8, name, prefix) or std.mem.eql(u8, name, prefix ++ "NONE")) continue;
        var lower: [name.len - prefix.len]u8 = undefined;
        const kind = std.meta.stringToEnum(failure.Kind, std.ascii.lowerString(&lower, name[prefix.len..]));
        try std.testing.expectEqual(@as(u32, @field(c, name)), @backingInt(kind orelse return error.MissingKind));
        kinds += 1;
    }
    try std.testing.expect(kinds > 20);
}
