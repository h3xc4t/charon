package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** An open file or directory of an engine, which closes it at the latest. */
public final class OpenFile implements AutoCloseable {
    private final Engine engine;
    final long number;

    OpenFile(Engine engine, long number) {
        this.engine = engine;
        this.number = number;
    }

    /** Uses a file that is a socket, such as one that was received. Close one of the two. */
    public Socket socket() {
        return new Socket(engine, this);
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

    /**
     * Reads a pipe or a device with one operation until its end. It needs {@link
     * Engine.Config#streamBuffers}.
     */
    public ItemStream<byte[]> readStream() {
        return engine.stream(
                (api, tag) -> api.readStream(number, ItemStream.WINDOW, tag),
                Native.Completion::data);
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
     * The file's own position, as an offset of the methods below. Windows refuses it for a file
     * that has offsets.
     */
    public static final long CURRENT_POSITION = Native.CURRENT_POSITION;

    /** The most parts of one vectored operation. */
    public static final int MAX_PARTS = 16;

    private static long position(long offset) {
        return offset == CURRENT_POSITION ? offset : checked(offset);
    }

    /**
     * Reads at an offset into parts of these sizes, filled from first to last. There are 1 to
     * {@link #MAX_PARTS} of them, none of them 0. The parts after the end of the file are empty.
     */
    public Operation<List<byte[]>> readVectored(long offset, int... sizes) {
        long start = position(offset);
        int[] copy = sizes.clone();
        for (int size : copy) {
            var _ = checked(size);
        }
        return engine.run(
                (api, tag) -> api.readVectored(number, start, copy, tag), Native.Completion::parts);
    }

    /**
     * Writes a copy of 1 to {@link #MAX_PARTS} parts at an offset, none of them empty, from first
     * to last. The result is the number of bytes, maybe fewer.
     */
    public Operation<Integer> writeVectored(long offset, byte[]... parts) {
        long start = position(offset);
        List<byte[]> list = List.of(parts);
        return engine.run(
                (api, tag) -> api.writeVectored(number, start, list, tag),
                Native.Completion::transferred);
    }

    /**
     * Copies up to {@code length} bytes from another file of the same engine inside the system. The
     * result is how many; 0 is the end of that file. Linux and FreeBSD only.
     */
    public Operation<Integer> copyRange(long offset, OpenFile from, long fromOffset, int length) {
        sameEngine(from);
        long start = position(offset);
        long fromStart = position(fromOffset);
        int most = Math.toIntExact(checked(length));
        return engine.run(
                (api, tag) -> api.copyRange(from.number, fromStart, number, start, most, tag),
                Native.Completion::transferred);
    }

    /**
     * Moves up to {@code length} bytes from another file of the same engine inside the system. The
     * result is how many; 0 is the end of the input. One of the two is a pipe, whose offset is
     * {@link #CURRENT_POSITION}. It waits while the input is empty or the output is full. Linux
     * only.
     */
    public Operation<Integer> splice(long offset, OpenFile from, long fromOffset, int length) {
        sameEngine(from);
        long start = position(offset);
        long fromStart = position(fromOffset);
        int most = Math.toIntExact(checked(length));
        return engine.run(
                (api, tag) -> api.splice(from.number, fromStart, number, start, most, tag),
                Native.Completion::transferred);
    }

    /**
     * Moves up to {@code length} bytes from another file of the same engine, by the best way that
     * the system has. Each of the two is a file, a pipe, a stream socket or a device. If the system
     * cannot move the bytes itself, they go through a buffer of the engine, at most 16 KiB of them
     * at a time. A file needs an offset and must not be open for direct I/O. That of a pipe, a
     * socket or a device is {@link #CURRENT_POSITION}. The result is how many were moved; 0 is the
     * end of the input. If it is canceled or fails, bytes that it took from a pipe, a socket or a
     * device can be lost.
     */
    public Operation<Integer> transfer(long offset, OpenFile from, long fromOffset, int length) {
        sameEngine(from);
        long start = position(offset);
        long fromStart = position(fromOffset);
        int most = Math.toIntExact(checked(length));
        return engine.run(
                (api, tag) -> api.transfer(from.number, fromStart, number, start, most, tag),
                Native.Completion::transferred);
    }

    /**
     * Copies up to {@code length} bytes from one pipe to this one. They stay in the first.
     * Otherwise it is like {@link #splice}.
     */
    public Operation<Integer> tee(OpenFile from, int length) {
        sameEngine(from);
        int most = Math.toIntExact(checked(length));
        return engine.run(
                (api, tag) -> api.tee(from.number, number, most, tag),
                Native.Completion::transferred);
    }

    private void sameEngine(OpenFile other) {
        long _ = other.numberFor(engine);
    }

    /** Its number, for an operation of that engine. */
    long numberFor(Engine user) {
        if (user != engine) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return number;
    }

    /**
     * What a file that was opened with {@link OpenMode#DIRECT} needs. The library aligns the memory
     * itself.
     *
     * @param offset divides each offset
     * @param length divides the length of each part
     * @param maxLength the most bytes of one operation, or 0 for no limit
     */
    public record Alignment(long offset, long length, long maxLength) {}

    /** What direct I/O on the file needs, or empty if it was opened without it. */
    public Optional<Alignment> directAlignment() {
        long[] found = engine.use(api -> api.directAlignment(number));
        return found[0] == 0
                ? Optional.empty()
                : Optional.of(new Alignment(found[0], found[1], found[2]));
    }

    /** A path that starts at this directory. */
    public Location at(String path) {
        return new Location(this, Path.of(path));
    }

    /** Writes the file through to storage. */
    public Operation<@Nullable Void> sync() {
        return engine.act((api, tag) -> api.sync(number, 0, tag));
    }

    /** As {@link #sync}, but metadata that reading the data does not need may stay behind. */
    public Operation<@Nullable Void> syncData() {
        return engine.act((api, tag) -> api.sync(number, 1, tag));
    }

    /**
     * Writes a range to storage. It covers no metadata, so the data may not survive a power
     * failure.
     */
    public Operation<@Nullable Void> syncRange(ByteRange range, SyncStep first, SyncStep... more) {
        int steps = first.number;
        for (SyncStep step : more) {
            steps |= step.number;
        }
        int all = steps;
        return engine.act(
                (api, tag) -> api.syncRange(number, range.offset(), range.length(), all, tag));
    }

    /** Reserves, releases or zeroes the space of a range, whose length must not be 0. */
    public Operation<@Nullable Void> allocate(ByteRange range, Allocation how) {
        return engine.act((api, tag) ->
                api.allocate(number, range.offset(), range.length(), how.number, tag));
    }

    /** Sets the length. What is added reads as zeros. */
    public Operation<@Nullable Void> truncate(long length) {
        return engine.act((api, tag) -> api.truncate(number, checked(length), tag));
    }

    /** Tells the system how a range will be used. */
    public Operation<@Nullable Void> advise(ByteRange range, Advice advice) {
        return engine.act((api, tag) ->
                api.advise(number, range.offset(), range.length(), advice.number, tag));
    }

    /** Locks a range until {@link #unlock} or until the file is closed, by default for one. */
    public Operation<@Nullable Void> lock(ByteRange range, LockMode... modes) {
        int flags = 0;
        for (LockMode mode : modes) {
            flags |= mode.number;
        }
        int all = flags;
        return engine.act((api, tag) -> api.lock(number, range.offset(), range.length(), all, tag));
    }

    /** Releases a lock, given as for {@link #lock}. */
    public Operation<@Nullable Void> unlock(ByteRange range) {
        return engine.act((api, tag) -> api.unlock(number, range.offset(), range.length(), tag));
    }

    /** Reads an extended attribute of up to {@code size} bytes. */
    public Operation<byte[]> attribute(String name, int size) {
        return engine.attribute(new Native.At(number, ""), name, size);
    }

    /** Writes an extended attribute. */
    public Operation<@Nullable Void> setAttribute(String name, byte[] value, AttributeMode mode) {
        Native.At owner = new Native.At(number, "");
        return engine.act((api, tag) -> api.setAttribute(owner, name, value, mode.number, tag));
    }

    /**
     * Waits until a socket, pipe or device is ready for one of these, and tells what holds. {@link
     * Readiness#ERROR} and {@link Readiness#HANG_UP} are always told, and cannot be asked for.
     */
    public Operation<Set<Readiness>> poll(Readiness first, Readiness... more) {
        int flags = first.flag;
        for (Readiness one : more) {
            flags |= one.flag;
        }
        int all = flags;
        return engine.run(
                (api, tag) -> api.poll(number, all, tag),
                completion -> Readiness.of(completion.value()));
    }

    /** Closes the file on the engine, and tells what the system reports only then. */
    public Operation<@Nullable Void> closeAsync() {
        return engine.act((api, tag) -> api.closeAsync(number, tag));
    }

    /**
     * Closes the file. After the engine was closed this does nothing.
     *
     * @throws CharonException {@link ErrorKind#BUSY} if an operation still uses it
     */
    @Override
    public void close() {
        try {
            engine.call(api -> api.close(number));
        } catch (CharonException refused) {
            if (refused.kind() != ErrorKind.CLOSED) {
                throw refused;
            }
        }
    }
}
