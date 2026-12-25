package io.github.h3xc4t.charon;

/** How to open a file. The modes from {@link #DIRECT} on are only for {@link Engine#openAt}. */
public enum OpenMode {
    /** For reading. */
    READ(1),
    /** For writing. */
    WRITE(2),
    /** Create the file if it does not exist. Needs {@link #WRITE}. */
    CREATE(4),
    /** Empty the file. Needs {@link #WRITE}. */
    TRUNCATE(8),
    /** Fail if the file exists. Needs {@link #CREATE}. */
    EXCLUSIVE(16),
    /** Go around the system's cache, which demands aligned offsets and sizes. */
    DIRECT(1 << 5),
    /** The file will be read from start to end. */
    SEQUENTIAL(1 << 6),
    /** The file will be read in no order. */
    RANDOM(1 << 7),
    /** Fail if the path leaves the file system where it starts. */
    SAME_FILE_SYSTEM(1 << 8),
    /** Fail if the path goes through a link that the system makes up, such as those in /proc. */
    NO_MAGIC_LINKS(1 << 9),
    /** Fail if any part of the path is a symbolic link. */
    NO_SYMLINKS(1 << 10),
    /** Fail if the path leaves the directory where it starts. */
    BENEATH(1 << 11),
    /** Treat the directory where the path starts as the root directory. */
    IN_ROOT(1 << 12);

    final int flag;

    OpenMode(int flag) {
        this.flag = flag;
    }

    static int flags(OpenMode first, OpenMode... more) {
        int flags = first.flag;
        for (OpenMode mode : more) {
            flags |= mode.flag;
        }
        return flags;
    }
}
