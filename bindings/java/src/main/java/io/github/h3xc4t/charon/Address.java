package io.github.h3xc4t.charon;

import org.jspecify.annotations.Nullable;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.HexFormat;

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

    /** A name without a file, on Linux. */
    final class UnixAbstract implements Address {
        private final byte[] name;

        /**
         * Copies the name.
         *
         * @param name the name, without the zero byte before it
         */
        public UnixAbstract(byte[] name) {
            this.name = name.clone();
        }

        /** A copy of the name. */
        public byte[] name() {
            return name.clone();
        }

        @Override
        public boolean equals(@Nullable Object other) {
            return other instanceof UnixAbstract that && Arrays.equals(name, that.name);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(name);
        }

        @Override
        public String toString() {
            return "UnixAbstract[name=" + HexFormat.of().formatHex(name) + "]";
        }
    }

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
