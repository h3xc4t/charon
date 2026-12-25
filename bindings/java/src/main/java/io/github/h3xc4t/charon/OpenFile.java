package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

/** An open file of an engine, which closes it at the latest. */
public final class OpenFile implements AutoCloseable {
    private final Engine engine;
    private final long number;

    OpenFile(Engine engine, long number) {
        this.engine = engine;
        this.number = number;
    }

    private static long checked(long offset) {
        if (offset < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return offset;
    }

    /** Reads up to {@code size} bytes at an offset. No bytes mean the end of the file. */
    public Operation<byte[]> read(int size, long offset) {
        return start(size, checked(offset));
    }

    /**
     * Reads at the file's own position, which Windows refuses for a file that has offsets. No bytes
     * mean the end of the file.
     */
    public Operation<byte[]> read(int size) {
        return start(size, Native.CURRENT_POSITION);
    }

    private Operation<byte[]> start(int size, long offset) {
        if (size < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return engine.run(
                (api, tag) -> api.read(number, offset, size, tag), Native.Completion::data);
    }

    /** Writes a copy of the data at an offset. The result is the number of bytes, maybe fewer. */
    public Operation<Integer> write(byte[] data, long offset) {
        return start(data, checked(offset));
    }

    /** Writes at the file's own position, which Windows refuses for a file that has offsets. */
    public Operation<Integer> write(byte[] data) {
        return start(data, Native.CURRENT_POSITION);
    }

    private Operation<Integer> start(byte[] data, long offset) {
        return engine.run(
                (api, tag) -> api.write(number, offset, data, tag), Native.Completion::transferred);
    }

    /**
     * Closes the file. After the engine was closed this does nothing.
     *
     * @throws CharonException {@link ErrorKind#BUSY} if an operation still uses it
     */
    @Override
    public void close() {
        try {
            engine.act(api -> api.close(number));
        } catch (CharonException refused) {
            if (refused.kind() != ErrorKind.CLOSED) {
                throw refused;
            }
        }
    }
}
