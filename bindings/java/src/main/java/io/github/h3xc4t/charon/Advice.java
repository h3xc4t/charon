package io.github.h3xc4t.charon;

/** How a range of a file will be used. */
public enum Advice {
    /** No particular use. */
    NORMAL(0),
    /** Reads in no order. */
    RANDOM(1),
    /** Reads from start to end. */
    SEQUENTIAL(2),
    /** It will be used soon. */
    WILL_NEED(3),
    /** It will not be used soon. */
    DONT_NEED(4),
    /** It will be used once. */
    NO_REUSE(5);

    final int number;

    Advice(int number) {
        this.number = number;
    }
}
