namespace Charon;

/// <summary>What failed, alike on every system.</summary>
public enum ErrorKind
{
    /// <summary>Nothing. No exception has it.</summary>
    None = 0,

    /// <summary>The operation was canceled, or the engine is shutting down.</summary>
    Canceled = 1,

    /// <summary>The time limit passed.</summary>
    TimedOut = 2,

    /// <summary>It would have to wait.</summary>
    WouldBlock = 3,

    /// <summary>A signal interrupted the call.</summary>
    Interrupted = 4,

    /// <summary>There is no such file or operation.</summary>
    NotFound = 5,

    /// <summary>The system does not allow it.</summary>
    PermissionDenied = 6,

    /// <summary>The file is closed, or not open for this.</summary>
    BadDescriptor = 7,

    /// <summary>An argument is wrong.</summary>
    InvalidInput = 8,

    /// <summary>The engine is full, or the file is in use.</summary>
    Busy = 9,

    /// <summary>This system or engine cannot do it.</summary>
    Unsupported = 10,

    /// <summary>The reader is gone.</summary>
    BrokenPipe = 11,

    /// <summary>The peer refused the connection.</summary>
    ConnectionRefused = 12,

    /// <summary>The peer reset the connection.</summary>
    ConnectionReset = 13,

    /// <summary>The connection was aborted.</summary>
    ConnectionAborted = 14,

    /// <summary>The socket is not connected.</summary>
    NotConnected = 15,

    /// <summary>The address is in use.</summary>
    AddressInUse = 16,

    /// <summary>The address is not of this machine.</summary>
    AddressNotAvailable = 17,

    /// <summary>The file exists.</summary>
    AlreadyExists = 18,

    /// <summary>A part of the path is not a directory.</summary>
    NotADirectory = 19,

    /// <summary>It is a directory.</summary>
    IsADirectory = 20,

    /// <summary>The directory is not empty.</summary>
    DirectoryNotEmpty = 21,

    /// <summary>The paths are on two file systems.</summary>
    CrossesDevices = 22,

    /// <summary>The system is short of something for now.</summary>
    TryAgain = 23,

    /// <summary>There is no memory.</summary>
    OutOfMemory = 24,

    /// <summary>A limit of the system is reached.</summary>
    LimitReached = 25,

    /// <summary>A pointer is wrong.</summary>
    BadAddress = 26,

    /// <summary>The data is malformed.</summary>
    InvalidData = 27,

    /// <summary>A step before it in a graph failed.</summary>
    FenceFailed = 28,

    /// <summary>Anything else. The code of the operating system may tell more.</summary>
    Other = 29,

    /// <summary>The engine is shut down, and every completion was taken.</summary>
    Closed = 1000,

    /// <summary>The library failed inside. Release the engine.</summary>
    Panic = 1001,
}
