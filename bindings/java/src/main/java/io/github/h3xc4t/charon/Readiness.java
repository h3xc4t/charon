package io.github.h3xc4t.charon;

import java.util.EnumSet;
import java.util.Set;

/** What a socket, pipe or device is ready for. */
public enum Readiness {
    /** Reading would not wait. */
    READ(1),
    /** There is priority data. */
    PRIORITY(2),
    /** Writing would not wait. */
    WRITE(4),
    /** There is an error. Only in results. */
    ERROR(8),
    /** The other end hung up. Only in results. */
    HANG_UP(16);

    final int flag;

    Readiness(int flag) {
        this.flag = flag;
    }

    static Set<Readiness> of(long flags) {
        EnumSet<Readiness> found = EnumSet.noneOf(Readiness.class);
        for (Readiness one : values()) {
            if ((flags & one.flag) != 0) {
                boolean _ = found.add(one);
            }
        }
        return found;
    }
}
