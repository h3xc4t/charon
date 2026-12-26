package io.github.h3xc4t.charon;

import org.jspecify.annotations.Nullable;

import java.net.InetAddress;
import java.time.Instant;
import java.util.OptionalInt;

/**
 * What a socket reports of a datagram, if its options turned it on.
 *
 * @param timestamp when the system received it, or null
 * @param hopLimit the TTL of IPv4 or the hop limit of IPv6
 * @param trafficClass the type of service of IPv4 or the traffic class of IPv6
 * @param destination the address to which it was sent, or null
 * @param networkInterface the index of the interface where it arrived, or 0
 * @param segmentSize not 0 if the data is several datagrams, each of this size but the last, which
 *     may be shorter
 * @param incomplete whether the system had more details than there was room for
 * @param undivided whether it is lost where one datagram ends and the next one begins
 */
public record DatagramDetails(
        @Nullable Instant timestamp,
        OptionalInt hopLimit,
        OptionalInt trafficClass,
        @Nullable InetAddress destination,
        int networkInterface,
        int segmentSize,
        boolean incomplete,
        boolean undivided) {}
