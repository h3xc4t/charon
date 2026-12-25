package io.github.h3xc4t.charon;

/** An option of an IPv4 or IPv6 stream socket whose value is a name. */
public enum NameOption {
    /** The algorithm for congestion control. Linux and FreeBSD. */
    CONGESTION(1),
    /** The TCP stack. FreeBSD. */
    TCP_STACK(2);

    final int number;

    NameOption(int number) {
        this.number = number;
    }
}
