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
    VSOCK_CONNECT_TIMEOUT(32),
    // The rest is only for a new socket, as a SocketSetting.
    /**
     * The nanoseconds before the first probe of an idle connection, rounded up to a second. It
     * turns probes on, as do the next two.
     */
    KEEP_ALIVE_IDLE(33),
    /** The nanoseconds between probes, rounded up to a second. */
    KEEP_ALIVE_INTERVAL(34),
    /** The probes without an answer that end a connection, at least 1. */
    KEEP_ALIVE_COUNT(35),
    /** Send data with the first packet of a connection: 0 or 1. */
    FAST_OPEN(36),
    /**
     * The bytes of each datagram that the system cuts a larger send into, from 1 to 65535. Linux.
     */
    SEGMENT_SIZE(37),
    /** Give this machine its own IPv4 multicast datagrams: 0 or 1. */
    MULTICAST_LOOP(38),
    /** Give this machine its own IPv6 multicast datagrams: 0 or 1. */
    MULTICAST_LOOP_IPV6(39),
    /** The TTL of IPv4 multicast datagrams, up to 255. */
    MULTICAST_TTL(40),
    /** The hop limit of IPv6 multicast datagrams, up to 255. */
    MULTICAST_HOPS(41),
    /**
     * The interface that sends IPv4 multicast datagrams, as one of its addresses: 0x7f000001 is
     * 127.0.0.1.
     */
    MULTICAST_INTERFACE(42),
    /** The interface that sends IPv6 multicast datagrams, as its index. */
    MULTICAST_INTERFACE_IPV6(43),
    /**
     * The nanoseconds for which a connection waits for data before it is accepted, rounded up to a
     * second. Linux, FreeBSD and DragonFly, of which only Linux uses the time.
     */
    DEFER_ACCEPT(44),
    /** Allow binding to an address that this machine does not have: 0 or 1. Some Unix systems. */
    FREE_BIND(45),
    /** Take connections for addresses of others: 0 or 1. Some Unix systems, with a privilege. */
    TRANSPARENT(46),
    /** Use the timestamps of TCP: 0 or 1. Windows. */
    TCP_TIMESTAMPS(47),
    /**
     * The processor that handles the connection: its number, plus its group shifted left by 32
     * bits, plus the NUMA node shifted left by 16 bits. Windows.
     */
    PROCESSOR(48),
    /** End a connection attempt at the first ICMP error: 0 or 1. Windows. */
    FAIL_ON_ICMP_ERROR(49),
    /** Take a random free port: 0 or 1. Windows and Apple systems. */
    RANDOM_PORT(50),
    /**
     * Take the local port as late as possible, so that connections can share it: 0 or 1. Windows.
     */
    REUSE_UNICAST_PORT(51),
    /** Take free ports for each local address and not for all of them: 0 or 1. Windows. */
    PORT_SCALABILITY(52),
    /**
     * Prefer this socket, among those that share its port, for packets that this processor
     * received. Linux.
     */
    INCOMING_CPU(53),
    /** The routing table. FreeBSD. */
    ROUTING_TABLE(54),
    /** Use only the interface with this index. Apple systems. */
    BOUND_INTERFACE(55),
    /** Let other processes of the same user share the port: 0 or 1. Apple systems. */
    SHARE_WITH_USER(56),
    /**
     * Give several datagrams of one sender at once: 0 or 1. The segment size of the details then
     * divides them. Linux.
     */
    COALESCE(57),
    /** Report the TTL or the hop limit of each datagram: 0 or 1. */
    REPORT_HOP_LIMIT(58),
    /** Report the type of service or the traffic class of each datagram: 0 or 1. */
    REPORT_TRAFFIC_CLASS(59),
    /** Report when the system received each datagram: 0 or 1. */
    REPORT_TIMESTAMP(60),
    /** Report the address and the interface where each datagram arrived: 0 or 1. Unix systems. */
    REPORT_DESTINATION(61),
    /** Report when each datagram was sent: 0 or 1. Linux. */
    TRANSMIT_REPORTS(62),
    /**
     * Take a time to send with each datagram: 1 for the time of day, 2 for the monotonic clock, 3
     * for the time since the start of the machine or 4 for TAI, plus 16 if it is the latest time,
     * and 32 to report a missed one as an error of the socket. Linux.
     */
    TRANSMIT_CLOCK(63);

    /** The system sends what is left after closing. */
    public static final long LINGER_OFF = -1;

    final int number;

    StreamOption(int number) {
        this.number = number;
    }
}
