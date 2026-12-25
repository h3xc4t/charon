package io.github.h3xc4t.charon;

/**
 * A part of a file.
 *
 * @param offset where it starts
 * @param length its length, or 0 for up to the end
 */
public record ByteRange(long offset, long length) {
    /** The whole file. */
    public static final ByteRange ALL = new ByteRange(0, 0);

    /** Refuses negative numbers. */
    public ByteRange {
        if (offset < 0 || length < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
    }
}
