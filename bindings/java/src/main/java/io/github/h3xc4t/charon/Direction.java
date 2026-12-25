package io.github.h3xc4t.charon;

/** A direction of a connection. */
public enum Direction {
    /** What the peer sends. */
    RECEIVE(1),
    /** What goes to the peer. */
    SEND(2),
    /** Both directions. */
    BOTH(3);

    final int number;

    Direction(int number) {
        this.number = number;
    }
}
