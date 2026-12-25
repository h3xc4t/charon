package io.github.h3xc4t.charon;

import java.util.EnumSet;
import java.util.Set;

/** What can happen to a file or directory. */
public enum Change {
    /** A name of the file was removed. It may have others. */
    DELETE(1),
    /** The contents changed, or the entries of a directory. */
    WRITE(2),
    /** A write made the file longer. */
    EXTEND(4),
    /** The attributes changed, or the size by truncation. */
    ATTRIBUTES(8),
    /** The file got another name. */
    LINK(16),
    /** The file was renamed. */
    RENAME(32),
    /** The file system was unmounted. This ends each watch. */
    REVOKE(64);

    final int flag;

    Change(int flag) {
        this.flag = flag;
    }

    static Set<Change> of(long flags) {
        EnumSet<Change> found = EnumSet.noneOf(Change.class);
        for (Change one : values()) {
            if ((flags & one.flag) != 0) {
                boolean _ = found.add(one);
            }
        }
        return found;
    }
}
