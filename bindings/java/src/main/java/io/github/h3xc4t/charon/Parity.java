package io.github.h3xc4t.charon;

/** The parity bit of a serial line. */
public enum Parity {
    /** No parity bit. */
    NONE(0),
    /** Even parity. */
    EVEN(1),
    /** Odd parity. */
    ODD(2);

    final int number;

    Parity(int number) {
        this.number = number;
    }
}
