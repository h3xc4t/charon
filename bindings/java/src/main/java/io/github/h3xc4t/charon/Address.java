package io.github.h3xc4t.charon;

import java.net.InetAddress;
import java.net.InetSocketAddress;

/** The address of a socket. */
public sealed interface Address {
    /** The kind of an address. */
    enum Family {
        /** An IPv4 address and port. */
        IPV4(1),
        /** An IPv6 address and port. */
        IPV6(2),
        /** The path of a Unix-domain socket. */
        UNIX(3),
        /** An abstract name of a Unix-domain socket, on Linux. */
        UNIX_ABSTRACT(4),
        /** A virtual machine, on Linux and macOS. */
        VSOCK(5);

        final int number;

        Family(int number) {
            this.number = number;
        }
    }

    /**
     * An IPv4 or IPv6 address and port.
     *
     * @param address must be resolved
     */
    record Ip(InetSocketAddress address) implements Address {}

    /**
     * The path of a Unix-domain socket.
     *
     * @param path the path
     */
    record Unix(String path) implements Address {}

    /**
     * A name without a file, on Linux.
     *
     * @param name the name in UTF-8, without the zero byte before it
     */
    record UnixAbstract(String name) implements Address {}

    /**
     * A virtual machine, on Linux and macOS.
     *
     * @param cid the context identifier of the machine
     * @param port the port
     */
    record Vsock(int cid, int port) implements Address {}

    /** A Unix-domain socket without a name. No operation takes it. */
    record Unnamed() implements Address {}

    /** An IP address and port. */
    static Address of(InetAddress address, int port) {
        return new Ip(new InetSocketAddress(address, port));
    }
}
