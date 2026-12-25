package io.github.h3xc4t.charon;

/**
 * The ends of a pipe. On Windows reading and writing them needs {@link Quirk#POOL_MAY_WAIT}.
 *
 * @param reader reads what was written
 * @param writer is written
 */
public record Pipe(OpenFile reader, OpenFile writer) implements AutoCloseable {
    /** Closes the ends that are still open, as {@link OpenFile#close} does. */
    @Override
    public void close() {
        try {
            close(reader);
        } finally {
            close(writer);
        }
    }

    private static void close(OpenFile end) {
        try {
            end.close();
        } catch (CharonException refused) {
            if (refused.kind() != ErrorKind.BAD_DESCRIPTOR) {
                throw refused;
            }
        }
    }
}
