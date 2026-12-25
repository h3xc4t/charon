package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

/**
 * Address space that {@link Engine#reserve} or {@link Engine#reserveFiles} reserved, in granules of
 * one size.
 *
 * <p>A granule is a buffer that the engine keeps. While an operation uses it, others are refused
 * with {@link ErrorKind#BUSY}. The address space stays until the engine is closed.
 */
public final class Memory {
    /** The file's own position, as the offset of {@link #readFile} and {@link #writeFile}. */
    public static final long CURRENT_POSITION = Native.CURRENT_POSITION;

    private final Engine engine;
    private final long number;

    Memory(Engine engine, long number) {
        this.engine = engine;
        this.number = number;
    }

    /**
     * Puts memory behind granules that have nothing behind them. It reads as zero. Except on Linux
     * and Windows this needs {@link Quirk#LAZY_COMMIT}.
     */
    public Operation<@Nullable Void> commit(int first, int count) {
        return engine.act((api, tag) -> api.commit(number, first, count, tag));
    }

    /**
     * Takes the memory of granules away. Their bytes are lost. Except on Linux and Windows this
     * needs {@link Quirk#DECOMMIT_MAY_LOSE_GRANULES}.
     */
    public Operation<@Nullable Void> decommit(int first, int count) {
        return engine.act((api, tag) -> api.decommit(number, first, count, tag));
    }

    /**
     * Maps a file into granules of {@link Engine#reserveFiles}. What is read into them changes the
     * file, which is open to read and write. The offset is a multiple of the size of a page, and of
     * 65536 on Windows. Except on Linux and Windows this needs {@link Quirk#MAP_MAY_LOSE_GRANULES}.
     */
    public Operation<@Nullable Void> map(OpenFile file, long offset, int first, int count) {
        long from = file.numberFor(engine);
        if (offset < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return engine.act((api, tag) -> api.map(number, first, count, from, offset, tag));
    }

    /** Takes a file out of granules. The quirk is that of {@link #map}. */
    public Operation<@Nullable Void> unmap(int first, int count) {
        return engine.act((api, tag) -> api.unmap(number, first, count, tag));
    }

    /** Tells the system how a granule will be used. */
    public Operation<@Nullable Void> advise(int granule, MemoryAdvice advice) {
        return engine.act((api, tag) -> api.adviseMemory(number, granule, advice.number, tag));
    }

    /**
     * Copies the data to the start of a granule that has memory. The result is the number of bytes.
     */
    public Operation<Integer> write(int granule, byte[] data) {
        return engine.run(
                (api, tag) -> api.writeMemory(number, granule, data, tag),
                Native.Completion::transferred);
    }

    /** Copies the first {@code size} bytes of a granule that has memory. */
    public Operation<byte[]> read(int granule, int size) {
        return engine.run(
                (api, tag) -> api.readMemory(number, granule, size, tag), Native.Completion::data);
    }

    /**
     * Reads from a file into a granule, at most until the end of the granule. The result is the
     * number of bytes. 0 is the end of the file.
     */
    public Operation<Integer> readFile(int granule, OpenFile file, long offset) {
        long from = file.numberFor(engine);
        long start = position(offset);
        return engine.run(
                (api, tag) -> api.readToMemory(from, start, number, granule, tag),
                Native.Completion::transferred);
    }

    /** Writes the first bytes of a granule to a file. The result is how many, maybe fewer. */
    public Operation<Integer> writeFile(int granule, long size, OpenFile file, long offset) {
        long to = file.numberFor(engine);
        long start = position(offset);
        return engine.run(
                (api, tag) -> api.writeFromMemory(to, start, number, granule, size, tag),
                Native.Completion::transferred);
    }

    private static long position(long offset) {
        if (offset < 0 && offset != CURRENT_POSITION) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return offset;
    }
}
