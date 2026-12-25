package io.github.h3xc4t.charon;

import java.util.EnumSet;
import java.util.Set;

/** What can happen on a serial line. */
public enum LineEvent {
    /** A byte arrived. Windows only. */
    INPUT(1),
    /** The last byte to send left the buffer. Windows only. */
    OUTPUT_EMPTY(4),
    /** Clear to send changed. */
    CTS(8),
    /** Data set ready changed. */
    DSR(16),
    /** Carrier detect changed. */
    CARRIER(32),
    /** The peer sent a break. Windows only. */
    BREAK(64),
    /** A byte arrived broken or was lost. Windows only. */
    ERROR(128),
    /** The line rang, or stopped to. */
    RING(256);

    final int flag;

    LineEvent(int flag) {
        this.flag = flag;
    }

    static Set<LineEvent> of(long flags) {
        EnumSet<LineEvent> found = EnumSet.noneOf(LineEvent.class);
        for (LineEvent one : values()) {
            if ((flags & one.flag) != 0) {
                boolean _ = found.add(one);
            }
        }
        return found;
    }
}
