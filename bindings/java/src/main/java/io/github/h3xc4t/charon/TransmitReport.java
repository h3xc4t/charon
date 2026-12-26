package io.github.h3xc4t.charon;

import java.time.Instant;

/**
 * When a datagram was sent.
 *
 * @param id counts the sends of the socket from 0 on
 * @param stage where the time was taken
 * @param time that time
 */
public record TransmitReport(int id, Stage stage, Instant time) {
    /** Where the system took the time. */
    public enum Stage {
        /** It entered the packet scheduler. */
        SCHEDULED,
        /** The driver of the device got it. */
        SENT,
        /** The peer acknowledged it. TCP. */
        ACKNOWLEDGED,
    }
}
