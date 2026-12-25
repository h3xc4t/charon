package io.github.h3xc4t.charon;

/** What a serial line has not given or sent yet. */
public enum SerialQueue {
    /** Bytes that came and were not read. */
    RECEIVED(1),
    /** Bytes that were written and not sent. */
    UNSENT(2);

    final int flag;

    SerialQueue(int flag) {
        this.flag = flag;
    }
}
