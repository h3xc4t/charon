package io.github.h3xc4t.charon;

/** An option of a stream socket. A system refuses one that it does not have. */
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
    TRAFFIC_CLASS(9),
    /** The unsent bytes below which the socket is ready to write. Linux and Apple systems. */
    NOT_SENT_LOW(10),
    /** The bytes that make the socket ready to read, at least 1. Not on Windows. */
    RECEIVE_LOW(11),
    /**
     * The largest segment in bytes, at least 1. Not on Windows. Apple systems want a connected
     * socket.
     */
    MAX_SEGMENT(12),
    /** The segments received before an acknowledgement. Windows, where version 11 takes only 1. */
    ACK_FREQUENCY(13),
    /**
     * Probe an idle connection: the milliseconds before the first probe, shifted left by 32 bits,
     * plus those between probes. Windows.
     */
    KEEP_ALIVE_TIMES(14),
    /** The nanoseconds for which a receive polls the queue of the device. Linux. */
    BUSY_POLL(15),
    /** Prefer polling to interrupts: 0 or 1. Linux. */
    PREFER_BUSY_POLL(16),
    /** The packets of one poll. Linux. */
    BUSY_POLL_BUDGET(17),
    /** The highest rate for sending in bytes per second, where 0xffffffff is no limit. Linux. */
    MAX_PACING_RATE(18),
    /** The mark for routing. Linux. */
    MARK(19),
    /** The priority in queues. Linux. */
    PRIORITY(20),
    /** Acknowledge at once: 0 or 1. The system may turn it off again. Linux. */
    QUICK_ACK(21),
    /**
     * The nanoseconds for which sent data may stay unacknowledged. 0 restores the default. Linux.
     */
    USER_TIMEOUT(22),
    /** Retransmit thin streams at a constant interval: 0 or 1. Linux. */
    THIN_LINEAR_TIMEOUTS(23),
    /** Hold back partial segments: 0 or 1. 0 sends them. Linux. */
    CORK(24),
    /** Hold back partial segments: 0 or 1. Apple systems. */
    NO_PUSH(25),
    /**
     * The nanoseconds after which connecting fails, in whole seconds. 0 restores the default. Apple
     * systems.
     */
    CONNECT_TIMEOUT(26),
    /** What the traffic is for, a number of {@link ServiceType}. Apple systems. */
    SERVICE_TYPE(27),
    /** A number that the firewall can match. FreeBSD. */
    USER_COOKIE(28),
    /** The size of the buffer of a VM socket. Linux. */
    VSOCK_BUFFER(29),
    /** The smallest buffer of a VM socket. Linux. */
    VSOCK_BUFFER_MIN(30),
    /** The largest buffer of a VM socket. Linux. */
    VSOCK_BUFFER_MAX(31),
    /** The nanoseconds for which connecting a VM socket waits. 0 restores the default. Linux. */
    VSOCK_CONNECT_TIMEOUT(32);

    /** The system sends what is left after closing. */
    public static final long LINGER_OFF = -1;

    final int number;

    StreamOption(int number) {
        this.number = number;
    }
}
