package io.github.h3xc4t.charon;

/** A step of {@link OpenFile#syncRange}. */
public enum SyncStep {
    /** Wait for writes that already run. */
    WAIT_BEFORE(1),
    /** Start to write what changed. */
    WRITE(2),
    /** Wait for the writes. */
    WAIT_AFTER(4);

    final int number;

    SyncStep(int number) {
        this.number = number;
    }
}
