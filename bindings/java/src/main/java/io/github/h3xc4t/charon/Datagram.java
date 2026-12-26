package io.github.h3xc4t.charon;

import org.jspecify.annotations.Nullable;

/**
 * A datagram that was received.
 *
 * @param data the bytes
 * @param sender who sent it, if the system told
 * @param truncated whether the datagram was longer, and the rest is gone
 * @param details what else the socket reports
 */
@SuppressWarnings("ArrayRecordComponent") // Compare the bytes, not the record.
public record Datagram(
        byte[] data, @Nullable Address sender, boolean truncated, DatagramDetails details) {}
