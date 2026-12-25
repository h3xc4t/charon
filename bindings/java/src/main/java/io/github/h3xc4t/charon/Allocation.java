package io.github.h3xc4t.charon;

/** What to do with the space of a range. */
public enum Allocation {
    /** Reserve space, and make the file longer if the range ends after it. */
    RESERVE(0),
    /** Reserve space and keep the file's length. */
    RESERVE_KEEP_SIZE(1),
    /** Release the space, which then reads as zeros. */
    PUNCH_HOLE(2),
    /** Make the range read as zeros. */
    ZERO(3);

    final int number;

    Allocation(int number) {
        this.number = number;
    }
}
