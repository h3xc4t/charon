//! The only file that calls the C API or casts pointers.

const std = @import("std");
const c = @import("c");
const failure = @import("failure.zig");
const Failure = failure.Failure;
const Outcome = failure.Outcome;

pub const Completion = c.charon_completion;
pub const current_position: u64 = std.math.maxInt(u64);

fn failed(status: c.charon_error) ?Failure {
    if (status.kind == c.CHARON_ERROR_NONE) return null;
    return .{ .kind = @fromBackingInt(@intCast(status.kind)), .os_code = status.os_code };
}

fn outcome(status: c.charon_error, value: anytype) Outcome(@TypeOf(value)) {
    return if (failed(status)) |refused| .{ .failed = refused } else .{ .completed = value };
}

/// Any thread may call these functions, except `free`.
pub const Native = struct {
    raw: *c.charon_engine,

    pub fn init(capacity: u32, workers: u32) Outcome(Native) {
        if (c.charon_abi_version() != c.CHARON_ABI_VERSION)
            return .{ .failed = .{ .kind = .unsupported } };
        var config: c.charon_config = .{
            .size = @sizeOf(c.charon_config),
            .capacity = capacity,
            .workers = workers,
            .flags = 0,
        };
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
        if (completion.value != 0) _ = native.close(completion.value);
        release(completion);
    }

    pub fn cancel(native: Native, operation: u64) ?Failure {
        return failed(c.charon_cancel(native.raw, operation));
    }

    /// Waits for the next completion. Null means that none comes any more. Pass it to `release`.
    pub fn wait(native: Native) ?Completion {
        var completion: Completion = undefined;
        const status = c.charon_wait(native.raw, c.CHARON_FOREVER, &completion);
        return if (failed(status) == null) completion else null;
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
    try expectEnum(File.Allocation, "CHARON_ALLOCATE_");
    try expectEnum(File.Advice, "CHARON_ADVICE_");
    try expectEnum(File.AttributeMode, "CHARON_ATTRIBUTE_");
    try expectEnum(File.Metadata.Kind, "CHARON_KIND_");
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
