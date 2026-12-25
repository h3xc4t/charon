//! How operations fail.

/// What failed, alike on every system. A newer library may report kinds that have no name here.
pub const Kind = enum(u32) {
    /// The operation was canceled, or the engine is shutting down.
    canceled = 1,
    /// The time limit passed.
    timed_out = 2,
    /// It would have to wait.
    would_block = 3,
    /// A signal interrupted the call.
    interrupted = 4,
    /// There is no such file or operation.
    not_found = 5,
    /// The system does not allow it.
    permission_denied = 6,
    /// The file is closed, or not open for this.
    bad_descriptor = 7,
    /// An argument is wrong.
    invalid_input = 8,
    /// The engine is full, or the file is in use.
    busy = 9,
    /// This system or engine cannot do it.
    unsupported = 10,
    /// The reader is gone.
    broken_pipe = 11,
    /// The peer refused the connection.
    connection_refused = 12,
    /// The peer reset the connection.
    connection_reset = 13,
    /// The connection was aborted.
    connection_aborted = 14,
    /// The socket is not connected.
    not_connected = 15,
    /// The address is in use.
    address_in_use = 16,
    /// The address is not of this machine.
    address_not_available = 17,
    /// The file exists.
    already_exists = 18,
    /// A part of the path is not a directory.
    not_a_directory = 19,
    /// It is a directory.
    is_a_directory = 20,
    /// The directory is not empty.
    directory_not_empty = 21,
    /// The paths are on two file systems.
    crosses_devices = 22,
    /// The system is short of something for now.
    try_again = 23,
    /// There is no memory.
    out_of_memory = 24,
    /// A limit of the system is reached.
    limit_reached = 25,
    /// A pointer is wrong.
    bad_address = 26,
    /// The data is malformed.
    invalid_data = 27,
    /// A step before it in a graph failed.
    fence_failed = 28,
    /// Anything else. The code of the operating system may tell more.
    other = 29,
    /// The engine is shut down, and every completion was taken.
    closed = 1000,
    /// The library failed inside. Release the engine.
    panic = 1001,
    _,

    /// The error of this kind.
    pub fn err(kind: Kind) Error {
        return switch (kind) {
            .canceled => error.Canceled,
            .timed_out => error.TimedOut,
            .would_block => error.WouldBlock,
            .interrupted => error.Interrupted,
            .not_found => error.NotFound,
            .permission_denied => error.PermissionDenied,
            .bad_descriptor => error.BadDescriptor,
            .invalid_input => error.InvalidInput,
            .busy => error.Busy,
            .unsupported => error.Unsupported,
            .broken_pipe => error.BrokenPipe,
            .connection_refused => error.ConnectionRefused,
            .connection_reset => error.ConnectionReset,
            .connection_aborted => error.ConnectionAborted,
            .not_connected => error.NotConnected,
            .address_in_use => error.AddressInUse,
            .address_not_available => error.AddressNotAvailable,
            .already_exists => error.AlreadyExists,
            .not_a_directory => error.NotADirectory,
            .is_a_directory => error.IsADirectory,
            .directory_not_empty => error.DirectoryNotEmpty,
            .crosses_devices => error.CrossesDevices,
            .try_again => error.TryAgain,
            .out_of_memory => error.OutOfMemory,
            .limit_reached => error.LimitReached,
            .bad_address => error.BadAddress,
            .invalid_data => error.InvalidData,
            .fence_failed => error.FenceFailed,
            .other => error.Other,
            .closed => error.Closed,
            .panic => error.Panic,
            _ => error.Other,
        };
    }
};

/// One error for each kind.
pub const Error = error{
    Canceled,
    TimedOut,
    WouldBlock,
    Interrupted,
    NotFound,
    PermissionDenied,
    BadDescriptor,
    InvalidInput,
    Busy,
    Unsupported,
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    AddressInUse,
    AddressNotAvailable,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    CrossesDevices,
    TryAgain,
    OutOfMemory,
    LimitReached,
    BadAddress,
    InvalidData,
    FenceFailed,
    Other,
    Closed,
    Panic,
};

/// What an operation did although it did not complete.
pub const Effect = enum(u32) {
    /// It changed nothing.
    none = 0,
    /// Some bytes moved first.
    partial = 1,
    /// Some bytes moved first, and others are gone.
    partial_loss = 2,
    /// It took full effect although it was canceled.
    committed = 3,
    /// What it did is unknown.
    uncertain = 4,
    _,
};

pub const Failure = struct {
    kind: Kind,
    /// The code of the system, or 0.
    os_code: i32 = 0,
    effect: Effect = .none,
    /// Bytes that moved before the failure.
    transferred: u32 = 0,
    /// Bytes that are gone.
    lost: u32 = 0,
};

/// A result, or a failure with its details. Use `get` if the error alone is enough.
pub fn Outcome(comptime T: type) type {
    return union(enum) {
        completed: T,
        failed: Failure,

        pub fn get(outcome: @This()) Error!T {
            return switch (outcome) {
                .completed => |value| value,
                .failed => |failure| failure.kind.err(),
            };
        }
    };
}
