package io.github.h3xc4t.charon;

/**
 * The ends of a pipe. On Windows reading and writing them needs {@link Quirk#POOL_MAY_WAIT}.
 *
 * @param reader reads what was written
 * @param writer is written
 */
public record Pipe(OpenFile reader, OpenFile writer) implements AutoCloseable {
    /** Closes both ends, as {@link OpenFile#close} does. */
    @Override
    public void close() {
        try {
            reader.close();
        } finally {
            writer.close();
        }
    }
}
