package io.github.h3xc4t.charon;

import org.jspecify.annotations.Nullable;

import java.net.InetAddress;

/**
 * How to send a datagram. Start with {@link #NONE}. A system without one of them refuses it.
 *
 * @param source the address of this machine to send from, or null. On FreeBSD the socket must be
 *     bound to a port of the unspecified address
 * @param networkInterface the index of the interface to use, or 0. For IPv4 not on FreeBSD
 * @param segmentSize not 0 if the system cuts the data into datagrams of this size. Linux
 * @param transmitTime when to send it, in nanoseconds of the clock that {@link
 *     StreamOption#TRANSMIT_CLOCK} chose, or 0. Linux
 * @param zeroCopy whether to send without the copy of the kernel: {@link Socket#sendZeroCopy}
 */
public record SendDetails(
        @Nullable InetAddress source,
        int networkInterface,
        int segmentSize,
        long transmitTime,
        boolean zeroCopy) {
    /** No details. */
    public static final SendDetails NONE = new SendDetails(null, 0, 0, 0, false);

    /** With this address to send from. */
    public SendDetails withSource(InetAddress address) {
        return new SendDetails(address, networkInterface, segmentSize, transmitTime, zeroCopy);
    }

    /** With this interface. */
    public SendDetails withNetworkInterface(int index) {
        return new SendDetails(source, index, segmentSize, transmitTime, zeroCopy);
    }

    /** With this size of a datagram. */
    public SendDetails withSegmentSize(int size) {
        return new SendDetails(source, networkInterface, size, transmitTime, zeroCopy);
    }

    /** With this time. */
    public SendDetails withTransmitTime(long nanoseconds) {
        return new SendDetails(source, networkInterface, segmentSize, nanoseconds, zeroCopy);
    }

    /** Without the copy of the kernel. */
    public SendDetails withZeroCopy() {
        return new SendDetails(source, networkInterface, segmentSize, transmitTime, true);
    }
}
