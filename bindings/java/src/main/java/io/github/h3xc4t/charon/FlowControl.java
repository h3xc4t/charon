package io.github.h3xc4t.charon;

/** How the ends of a serial line stop each other. */
public enum FlowControl {
    /** Not at all. */
    NONE(0),
    /** The RTS and CTS lines. */
    HARDWARE(1),
    /** The characters XON and XOFF. */
    SOFTWARE(2);

    final int number;

    FlowControl(int number) {
        this.number = number;
    }
}
