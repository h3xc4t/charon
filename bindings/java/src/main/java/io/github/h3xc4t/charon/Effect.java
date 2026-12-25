package io.github.h3xc4t.charon;

/** What an operation did although it did not complete. */
public enum Effect {
    /** It changed nothing. */
    NONE,
    /** Some bytes moved first. */
    PARTIAL,
    /** Some bytes moved first, and others are gone. */
    PARTIAL_LOSS,
    /** It took full effect although it was canceled. */
    COMMITTED,
    /** What it did is unknown. */
    UNCERTAIN;

    static Effect of(int number) {
        return number >= 0 && number < values().length ? values()[number] : UNCERTAIN;
    }
}
