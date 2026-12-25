package io.github.h3xc4t.charon;

/** How a socket carries data. */
public enum SocketKind {
    /** A byte stream: TCP for IP addresses. */
    STREAM(1),
    /** Datagrams: UDP for IP addresses. */
    DATAGRAM(2),
    /** Packets in sequence. */
    SEQUENCED(3);

    final int number;

    SocketKind(int number) {
        this.number = number;
    }
}
