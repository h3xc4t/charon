package io.github.h3xc4t.charon;

/** An option of an IPv4 or IPv6 stream socket. */
public enum StreamOption {
    /** Send small amounts at once: 0 or 1. */
    NO_DELAY(1),
    /** Probe an idle connection: 0 or 1. */
    KEEP_ALIVE(2),
    /**
     * 0 makes closing reset the connection, and {@link #LINGER_OFF} undoes that. Other values are
     * refused.
     */
    LINGER(3),
    /** The size of the receive buffer. */
    RECEIVE_BUFFER(4),
    /** The size of the send buffer. */
    SEND_BUFFER(5),
    /** The time to live of IPv4 packets. */
    TTL(6),
    /** The hop limit of IPv6 packets. */
    HOP_LIMIT(7),
    /** The type of service of IPv4 packets. */
    TYPE_OF_SERVICE(8),
    /** The traffic class of IPv6 packets. */
    TRAFFIC_CLASS(9);

    /** The system sends what is left after closing. */
    public static final long LINGER_OFF = -1;

    final int number;

    StreamOption(int number) {
        this.number = number;
    }
}
