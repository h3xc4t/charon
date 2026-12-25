package io.github.h3xc4t.charon;

/** What a file is. */
public enum FileKind {
    /** Something else. */
    OTHER(0),
    /** A regular file. */
    FILE(1),
    /** A directory. */
    DIRECTORY(2),
    /** A symbolic link. */
    SYMLINK(3),
    /** A named pipe. */
    FIFO(4),
    /** A socket. */
    SOCKET(5),
    /** A device that gives a stream. */
    CHARACTER_DEVICE(6),
    /** A device that has blocks. */
    BLOCK_DEVICE(7);

    final int number;

    FileKind(int number) {
        this.number = number;
    }

    static FileKind of(int number) {
        for (FileKind kind : values()) {
            if (kind.number == number) {
                return kind;
            }
        }
        return OTHER;
    }
}
