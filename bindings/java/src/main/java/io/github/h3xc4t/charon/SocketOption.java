package io.github.h3xc4t.charon;

/** An option of a new socket. */
public enum SocketOption {
    /** Send small amounts at once. */
    NO_DELAY(1),
    /** Probe idle connections. */
    KEEP_ALIVE(2),
    /** Allow broadcasts. */
    BROADCAST(4),
    /** Allow binding to an address that old connections still use. */
    REUSE_ADDRESS(8),
    /** Let several sockets listen on one port. Not with {@link #REUSE_ADDRESS}. */
    SHARE_PORT(16),
    /** Take IPv6 only. */
    IPV6_ONLY(32),
    /** Take IPv4 on an IPv6 socket too. Not with {@link #IPV6_ONLY}. */
    DUAL_STACK(64);

    final int flag;

    SocketOption(int flag) {
        this.flag = flag;
    }
}
