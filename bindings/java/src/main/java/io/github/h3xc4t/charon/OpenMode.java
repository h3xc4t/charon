package io.github.h3xc4t.charon;

/** How to open a file. */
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
    EXCLUSIVE(16);

    final int flag;

    OpenMode(int flag) {
        this.flag = flag;
    }
}
