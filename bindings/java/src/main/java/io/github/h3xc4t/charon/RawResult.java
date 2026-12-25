package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

/**
 * What a command gave.
 *
 * @param value what it returned
 * @param memory its memory afterwards, or nothing if it had none
 */
@SuppressWarnings("ArrayRecordComponent") // a copy of its own
public record RawResult(int value, byte[] memory) {
    static RawResult of(Native.Completion completion) {
        return new RawResult(completion.transferred(), completion.data());
    }
}
