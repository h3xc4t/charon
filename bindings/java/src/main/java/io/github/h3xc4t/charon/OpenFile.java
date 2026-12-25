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

    /**
     * Waits for one of these changes of the file or directory, and tells what happened. Linux needs
     * io_uring, and illumos and Solaris need {@link Quirk#WATCH_MISSES_TRUNCATION}. Windows takes
     * only a directory, and only changes of its entries and attributes.
     */
    public Operation<Set<Change>> watch(Change first, Change... more) {
        int flags = first.flag;
        for (Change one : more) {
            flags |= one.flag;
        }
        int all = flags;
        return engine.run(
                (api, tag) -> api.device(Native.Device.WATCH, number, all, tag),
                completion -> Change.of(completion.value()));
    }

    /** Waits for the work behind a {@code sync_file} of Linux, such as that of a GPU. */
    public Operation<@Nullable Void> waitFence() {
        return engine.act((api, tag) -> api.device(Native.Device.FENCE_WAIT, number, tag));
    }

    /**
     * Puts a serial line in raw mode with these settings. If the system does not take all of them,
     * it gets the old ones back.
     */
    public Operation<@Nullable Void> configureSerial(SerialSettings settings) {
        int[] raw = {
            settings.baud(),
            settings.dataBits(),
            settings.parity().number,
            settings.stopBits(),
            settings.flow().number
        };
        return engine.act((api, tag) -> api.configureSerial(number, raw, tag));
    }

    /** Discards bytes of a serial line that were not read, or not sent. */
    public Operation<@Nullable Void> discardSerial(SerialQueue first, SerialQueue... more) {
        int flags = first.flag;
        for (SerialQueue one : more) {
            flags |= one.flag;
        }
        int all = flags;
        return engine.act((api, tag) -> api.device(Native.Device.SERIAL_DISCARD, number, all, tag));
    }

    /** Refuses further opens of a serial line, or allows them again. */
    public Operation<@Nullable Void> setExclusive(boolean exclusive) {
        return engine.act((api, tag) ->
                api.device(Native.Device.SERIAL_EXCLUSIVE, number, exclusive ? 1 : 0, tag));
    }

    /** Waits until a serial line has sent everything. This needs {@link Quirk#POOL_MAY_WAIT}. */
    public Operation<@Nullable Void> drainSerial() {
        return engine.act((api, tag) -> api.device(Native.Device.SERIAL_DRAIN, number, tag));
    }

    /**
     * Waits for one of these events of a serial line, and tells what happened. Linux needs {@link
     * Quirk#POOL_MAY_WAIT}. Only Linux and Windows have this.
     */
    public Operation<Set<LineEvent>> waitSerial(LineEvent first, LineEvent... more) {
        int flags = first.flag;
        for (LineEvent one : more) {
            flags |= one.flag;
        }
        int all = flags;
        return engine.run(
                (api, tag) -> api.device(Native.Device.SERIAL_WAIT, number, all, tag),
                completion -> LineEvent.of(completion.value()));
    }

    /** Asks an I2C adapter of Linux for its functions, the bits {@code I2C_FUNC_*}. */
    public Operation<Long> i2cFunctions() {
        return engine.run(
                (api, tag) -> api.device(Native.Device.I2C_FUNCTIONS, number, tag),
                Native.Completion::value);
    }

    /** Selects the device that later transfers go to, by its address from 0 to 127. */
    public Operation<@Nullable Void> selectI2c(int address) {
        within(address, 0x7f);
        return engine.act((api, tag) -> api.selectI2c(number, (byte) address, tag));
    }

    /**
     * Runs an SMBus transfer with the selected device, and gives the byte or word that it read.
     * {@code command}, a byte, and {@code value}, a byte or word, are 0 for a transfer that has
     * none.
     */
    public Operation<Integer> transferSmbus(SmbusTransfer transfer, int command, int value) {
        within(command, 0xff);
        within(value, 0xffff);
        return engine.run(
                (api, tag) ->
                        api.transferSmbus(
                                number, transfer.number, (byte) command, (short) value, tag),
                completion -> (int) completion.value());
    }

    /**
     * Runs an {@code fcntl(2)} command that charon knows and that has no argument, and gives its
     * result. A command that may wait needs {@link Quirk#RAW_CONTROL_MAY_BLOCK}. Windows has none.
     */
    public Operation<Integer> fcntl(int command) {
        return engine.run(
                (api, tag) -> api.fcntl(number, command, null, tag),
                Native.Completion::transferred);
    }

    /** Runs a command as {@link #fcntl(int)} does, with a number. */
    public Operation<Integer> fcntl(int command, int value) {
        return engine.run(
                (api, tag) -> api.fcntl(number, command, value, tag),
                Native.Completion::transferred);
    }

    /**
     * Runs any {@code fcntl(2)} command.
     *
     * <p>The caller vouches that the command uses only the memory of its argument, keeps no
     * pointer, and changes nothing that the engine relies on: {@code O_NONBLOCK}, close-on-exec,
     * duplicates of the descriptor, and signals to the process. One that charon does not know needs
     * a library built with {@code charon_hazmat}, and {@link Quirk#RAW_CONTROL_MAY_BLOCK}.
     */
    public Operation<RawResult> unsafeFcntl(int command, RawArgument argument) {
        return engine.run(
                (api, tag) ->
                        api.unsafeFcntl(
                                number,
                                command,
                                argument.kind,
                                argument.value,
                                argument.memory,
                                tag),
                RawResult::of);
    }

    /**
     * Runs an {@code ioctl(2)} request, or a control code of Windows. The caller vouches for it as
     * for {@link #unsafeFcntl}. It needs a library built with {@code charon_hazmat}, and {@link
     * Quirk#RAW_CONTROL_MAY_BLOCK}.
     */
    public Operation<RawResult> unsafeIoctl(long request, RawArgument argument) {
        return engine.run(
                (api, tag) ->
                        api.unsafeIoctl(
                                number,
                                request,
                                argument.kind,
                                argument.value,
                                argument.memory,
                                tag),
                RawResult::of);
    }

    /**
     * Gives a command of io_uring to the driver of the file. {@code payload} has 16 or 80 bytes,
     * and the driver gets a copy of {@code data}. The caller vouches for it as for {@link
     * #unsafeFcntl}. It needs a library built with {@code charon_hazmat}.
     */
    public Operation<RawResult> unsafeUringCommand(int command, byte[] payload, byte[] data) {
        return engine.run(
                (api, tag) -> api.unsafeUringCommand(number, command, payload, data, tag),
                RawResult::of);
    }

    private static void within(int value, int most) {
        if (value < 0 || value > most) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
    }

    /** Waits until a client opens the pipe of this server end. Windows only. */
    public Operation<@Nullable Void> connectPipe() {
        return engine.act((api, tag) -> api.device(Native.Device.PIPE_CONNECT, number, tag));
    }

    /** Disconnects the client of this server end. What it did not read is lost. Windows only. */
    public Operation<@Nullable Void> disconnectPipe() {
        return engine.act((api, tag) -> api.device(Native.Device.PIPE_DISCONNECT, number, tag));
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
