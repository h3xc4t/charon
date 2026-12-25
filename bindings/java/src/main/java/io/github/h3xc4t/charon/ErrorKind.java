package io.github.h3xc4t.charon;

/** What failed, alike on every system. */
public enum ErrorKind {
    /** The operation was canceled, or the engine is shutting down. */
    CANCELED(1),
    /** The time limit passed. */
    TIMED_OUT(2),
    /** It would have to wait. */
    WOULD_BLOCK(3),
    /** A signal interrupted the call. */
    INTERRUPTED(4),
    /** There is no such file or operation. */
    NOT_FOUND(5),
    /** The system does not allow it. */
    PERMISSION_DENIED(6),
    /** The file is closed, or not open for this. */
    BAD_DESCRIPTOR(7),
    /** An argument is wrong. */
    INVALID_INPUT(8),
    /** The engine is full, or the file is in use. */
    BUSY(9),
    /** This system or engine cannot do it. */
    UNSUPPORTED(10),
    /** The reader is gone. */
    BROKEN_PIPE(11),
    /** The peer refused the connection. */
    CONNECTION_REFUSED(12),
    /** The peer reset the connection. */
    CONNECTION_RESET(13),
    /** The connection was aborted. */
    CONNECTION_ABORTED(14),
    /** The socket is not connected. */
    NOT_CONNECTED(15),
    /** The address is in use. */
    ADDRESS_IN_USE(16),
    /** The address is not of this machine. */
    ADDRESS_NOT_AVAILABLE(17),
    /** The file exists. */
    ALREADY_EXISTS(18),
    /** A part of the path is not a directory. */
    NOT_A_DIRECTORY(19),
    /** It is a directory. */
    IS_A_DIRECTORY(20),
    /** The directory is not empty. */
    DIRECTORY_NOT_EMPTY(21),
    /** The paths are on two file systems. */
    CROSSES_DEVICES(22),
    /** The system is short of something for now. */
    TRY_AGAIN(23),
    /** There is no memory. */
    OUT_OF_MEMORY(24),
    /** A limit of the system is reached. */
    LIMIT_REACHED(25),
    /** A pointer is wrong. */
    BAD_ADDRESS(26),
    /** The data is malformed. */
    INVALID_DATA(27),
    /** A step before it in a graph failed. */
    FENCE_FAILED(28),
    /** Anything else. The code of the operating system may tell more. */
    OTHER(29),
    /** The engine is shut down, and every completion was taken. */
    CLOSED(1000),
    /** The library failed inside. Release the engine. */
    PANIC(1001);

    private final int number;

    ErrorKind(int number) {
        this.number = number;
    }

    /** A number of a newer library is {@link #OTHER}. */
    static ErrorKind of(int number) {
        for (ErrorKind kind : values()) {
            if (kind.number == number) {
                return kind;
            }
        }
        return OTHER;
    }
}
