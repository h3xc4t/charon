package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * An engine on a thread of its own. Any thread may use it. Close it, or its threads stay.
 *
 * <p>A second thread delivers the completions.
 */
public final class Engine implements AutoCloseable {
    /**
     * The settings of an engine.
     *
     * @param capacity the most operations that run at once, and the most open files
     * @param workers the number of threads for calls that block
     * @param quirks what the engine may do that it refuses by default
     * @param backends what the engine may use, or none for all
     * @param ringEntries the submission entries of Linux io_uring
     * @param elasticWorkers the number of threads that the engine may add under load
     * @param elasticIdle how long such a thread waits for work before it ends
     * @param releaseGrace the longest wait of {@link #close} under {@link
     *     Quirk#LEAK_UNRELEASED_ZERO_COPY}
     * @param streamBuffers the buffers for {@link Socket#receiveStream} and {@link
     *     OpenFile#readStream}, a power of two up to 32768, or 0 for an engine without such streams
     * @param streamBufferSize the size of each
     */
    public record Config(
            int capacity,
            int workers,
            Set<Quirk> quirks,
            Set<Backend> backends,
            int ringEntries,
            int elasticWorkers,
            Duration elasticIdle,
            Duration releaseGrace,
            int streamBuffers,
            int streamBufferSize) {
        /** Copies the sets. */
        public Config {
            quirks = Set.copyOf(quirks);
            backends = Set.copyOf(backends);
        }

        /** The defaults with other limits. */
        public Config(int capacity, int workers) {
            this(
                    capacity,
                    workers,
                    Set.of(),
                    Set.of(),
                    256,
                    0,
                    Duration.ofSeconds(10),
                    Duration.ofSeconds(5),
                    0,
                    4096);
        }

        /** The defaults. */
        public Config() {
            this(256, 4);
        }

        /** The same settings with these quirks. */
        public Config with(Quirk... some) {
            return new Config(
                    capacity,
                    workers,
                    Set.of(some),
                    backends,
                    ringEntries,
                    elasticWorkers,
                    elasticIdle,
                    releaseGrace,
                    streamBuffers,
                    streamBufferSize);
        }

        /** The same settings with buffers for streams. */
        public Config withStreams(int buffers, int size) {
            return new Config(
                    capacity,
                    workers,
                    quirks,
                    backends,
                    ringEntries,
                    elasticWorkers,
                    elasticIdle,
                    releaseGrace,
                    buffers,
                    size);
        }

        /** The numbers of {@code charon_config} after its size. */
        int[] numbers() {
            return new int[] {
                capacity,
                workers,
                Quirk.number(quirks),
                Backend.number(backends),
                ringEntries,
                elasticWorkers,
                milliseconds(elasticIdle),
                milliseconds(releaseGrace),
                streamBuffers,
                streamBufferSize
            };
        }

        // At least one, because 0 takes the default.
        private static int milliseconds(Duration time) {
            if (time.isNegative()) {
                throw new IllegalArgumentException("negative time");
            }
            return Math.max(1, Math.toIntExact(time.toMillis()));
        }
    }

    /**
     * What waits for the completions of an operation.
     *
     * @param finish takes what it needs out of a completion, and returns the action that hands it
     *     over
     * @param lose is told that no completion comes any more
     */
    private record Pending(
            Function<Native.Completion, Runnable> finish, Consumer<CharonException> lose) {}

    interface Call<T> {
        T on(Native engine) throws Native.Refused;
    }

    interface Action {
        void on(Native engine) throws Native.Refused;
    }

    interface Start {
        long on(Native engine, long tag) throws Native.Refused;
    }

    private final Native engine;
    // Held for reading during each call, so that nothing uses the engine once it is released.
    private final ReentrantReadWriteLock life = new ReentrantReadWriteLock();
    private boolean released;
    private final ConcurrentHashMap<Long, Pending> pending = new ConcurrentHashMap<>();
    private final AtomicLong tags = new AtomicLong();
    private final Thread delivery;

    /** Starts an engine with the defaults. */
    public Engine() {
        this(new Config());
    }

    /** Starts an engine. */
    public Engine(Config config) {
        try {
            engine = Native.start(config.numbers());
        } catch (Native.Refused refused) {
            throw failure(refused);
        }
        delivery = Thread.ofPlatform().name("charon-java").daemon().unstarted(this::deliver);
        delivery.start();
    }

    private static CharonException failure(Native.Refused refused) {
        return new CharonException(ErrorKind.of(refused.kind), refused.osCode);
    }

    private void deliver() {
        try (Arena arena = Arena.ofConfined()) {
            Native.Completion completion = new Native.Completion(arena);
            while (true) {
                engine.await(completion);
                long tag = completion.tag();
                Pending operation = completion.more() ? pending.get(tag) : pending.remove(tag);
                Runnable handOver =
                        operation == null ? () -> {} : operation.finish.apply(completion);
                completion.release();
                handOver.run();
            }
        } catch (Native.Refused ended) {
            // Nothing is left here, unless the engine broke.
            for (Long tag : pending.keySet()) {
                Pending left = pending.remove(tag);
                if (left != null) {
                    CharonException lost =
                            new CharonException(ErrorKind.CLOSED, 0, Effect.UNCERTAIN, 0, 0);
                    left.lose.accept(lost);
                }
            }
        } finally {
            life.writeLock().lock();
            try {
                released = true;
                engine.free();
            } finally {
                life.writeLock().unlock();
            }
        }
    }

    <T> T use(Call<T> call) {
        life.readLock().lock();
        try {
            if (released) {
                throw new CharonException(ErrorKind.CLOSED, 0);
            }
            return call.on(engine);
        } catch (Native.Refused refused) {
            throw failure(refused);
        } finally {
            life.readLock().unlock();
        }
    }

    void call(Action action) {
        boolean _ =
                use(api -> {
                    action.on(api);
                    return true;
                });
    }

    <T extends @Nullable Object> Operation<T> run(
            Start start, Function<Native.Completion, T> result) {
        Operation<T> operation = new Operation<>(this, result);
        operation.started(start(start, new Pending(operation::finish, operation::lose)));
        return operation;
    }

    <T> ItemStream<T> stream(Start start, Function<Native.Completion, T> item) {
        ItemStream<T> stream = new ItemStream<>(this, item);
        stream.started(start(start, new Pending(stream::finish, stream::end)));
        return stream;
    }

    private long start(Start start, Pending operation) {
        // Before the start, because the completion may come before it returns.
        long tag = tags.incrementAndGet();
        var _ = pending.put(tag, operation);
        boolean accepted = false;
        try {
            long number = use(api -> start.on(api, tag));
            accepted = true;
            return number;
        } finally {
            if (!accepted) {
                var _ = pending.remove(tag);
            }
        }
    }

    void cancel(long number) {
        try {
            call(api -> api.cancel(number));
        } catch (CharonException refused) {
            if (refused.kind() != ErrorKind.NOT_FOUND && refused.kind() != ErrorKind.CLOSED) {
                throw refused;
            }
            // It has ended: its completion is on its way.
        }
    }

    boolean delivers() {
        return Thread.currentThread() == delivery;
    }

    /** Whether this engine can run an operation of charon, such as "Read". */
    public boolean supports(String operation) {
        return use(api -> api.supports(operation));
    }

    /**
     * Reserves address space for {@code count} granules. It takes no memory yet. The size of a
     * granule is a power of two and at least a page of the system. An engine has at most 16
     * reservations.
     */
    public Memory reserve(long granule, int count) {
        return new Memory(this, use(api -> api.reserve(granule, count, false)));
    }

    /**
     * As {@link #reserve}, but the granules are for {@link Memory#map}. Only the system reads and
     * writes them: {@link Memory#read} and {@link Memory#write} refuse them. On Windows a granule
     * has at least 65536 bytes.
     */
    public Memory reserveFiles(long granule, int count) {
        return new Memory(this, use(api -> api.reserve(granule, count, true)));
    }

    /** Ends after the duration. A negative one is zero. */
    public Operation<@Nullable Void> sleep(Duration duration) {
        long nanoseconds;
        try {
            nanoseconds = Math.max(duration.toNanos(), 0);
        } catch (ArithmeticException tooLong) {
            nanoseconds = duration.isNegative() ? 0 : Long.MAX_VALUE;
        }
        long time = nanoseconds;
        return act((api, tag) -> api.sleep(time, tag));
    }

    Operation<@Nullable Void> act(Start start) {
        return run(start, _ -> null);
    }

    /** Opens a file. The calling thread waits for the system to do so. */
    public OpenFile open(Path path, OpenMode first, OpenMode... more) {
        int flags = OpenMode.flags(first, more);
        return new OpenFile(this, use(api -> api.open(path.toString(), flags)));
    }

    /** Opens a file on the engine. If the operation is canceled, no file stays open. */
    public Operation<OpenFile> openAt(Location path, OpenMode first, OpenMode... more) {
        int flags = OpenMode.flags(first, more);
        return run(
                (api, tag) -> api.openAt(path.at(), flags, tag),
                completion -> new OpenFile(this, completion.value()));
    }

    /** Creates a socket. If the operation is canceled, no socket stays open. */
    public Operation<Socket> socket(
            Address.Family family, SocketKind kind, SocketOption... options) {
        int flags = 0;
        for (SocketOption option : options) {
            flags |= option.flag;
        }
        int all = flags;
        return run(
                (api, tag) -> api.socket(family.number, kind.number, all, tag),
                completion -> new Socket(this, completion.value()));
    }

    /** Creates a pipe. If the operation is canceled, no end stays open. */
    public Operation<Pipe> pipe() {
        return run(
                (api, tag) -> api.pipe(tag),
                completion ->
                        new Pipe(
                                new OpenFile(this, completion.value()),
                                new OpenFile(this, completion.second())));
    }

    /**
     * Starts a program. Closing the engine does not end the child. If nobody takes the result, no
     * child stays.
     */
    public Operation<Child> spawn(Command command) {
        Native.Command numbers = command.numbers();
        return run(
                (api, tag) -> api.spawn(numbers, tag),
                completion -> new Child(this, completion.value(), completion.second()));
    }

    /**
     * Finds up to 16 IPv4 and IPv6 addresses of a host. Each gets the port. Except on Windows it
     * needs {@link Quirk#DNS_MAY_BLOCK}: a lookup that runs cannot be canceled.
     */
    public Operation<List<Address>> resolve(String host, int port) {
        return resolve(host, port, 0);
    }

    /** As {@link #resolve(String, int)}, with addresses of one family. */
    public Operation<List<Address>> resolve(String host, int port, Address.Family family) {
        return resolve(host, port, family.number);
    }

    private Operation<List<Address>> resolve(String host, int port, int family) {
        return run(
                (api, tag) -> api.resolve(host, port, family, tag),
                completion -> completion.addresses().stream().map(Socket::address).toList());
    }

    private static int flags(LinkOption... options) {
        return options.length == 0 ? 0 : 1;
    }

    /** Reads the metadata of a file, or of a symbolic link itself. */
    public Operation<Metadata> metadata(Location path, LinkOption... options) {
        return run((api, tag) -> api.stat(path.at(), flags(options), tag), Metadata::of);
    }

    /** Creates a directory. */
    public Operation<@Nullable Void> createDirectory(Location path) {
        return act((api, tag) -> api.createDirectory(path.at(), tag));
    }

    /** Removes a file, or a symbolic link itself. */
    public Operation<@Nullable Void> removeFile(Location path) {
        return act((api, tag) -> api.removeFile(path.at(), tag));
    }

    /** Removes an empty directory. */
    public Operation<@Nullable Void> removeDirectory(Location path) {
        return act((api, tag) -> api.removeDirectory(path.at(), tag));
    }

    /** Renames a file or directory. It replaces a file that has the new name. */
    public Operation<@Nullable Void> rename(Location from, Location to) {
        return act((api, tag) -> api.rename(from.at(), to.at(), tag));
    }

    /** Creates a symbolic link that says {@code target}. */
    public Operation<@Nullable Void> createSymlink(Location link, Path target) {
        return act((api, tag) -> api.symlink(target.toString(), link.at(), tag));
    }

    /** Gives a file another name. */
    public Operation<@Nullable Void> link(Location from, Location to, LinkOption... options) {
        return act((api, tag) -> api.link(from.at(), to.at(), flags(options), tag));
    }

    /** Reads an extended attribute of up to {@code size} bytes. */
    public Operation<byte[]> attribute(Path path, String name, int size) {
        return attribute(new Native.At(0, path.toString()), name, size);
    }

    Operation<byte[]> attribute(Native.At owner, String name, int size) {
        if (size < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return run((api, tag) -> api.getAttribute(owner, name, size, tag), Native.Completion::data);
    }

    /** Writes an extended attribute. */
    public Operation<@Nullable Void> setAttribute(
            Path path, String name, byte[] value, AttributeMode mode) {
        Native.At owner = new Native.At(0, path.toString());
        return act((api, tag) -> api.setAttribute(owner, name, value, mode.number, tag));
    }

    /**
     * Cancels what runs, waits for that, and closes the files. A second call does nothing.
     *
     * <p>In an action that depends on an operation, on the thread that delivers completions, this
     * does not wait.
     */
    @Override
    public void close() {
        try {
            call(api -> api.shutdown());
        } catch (CharonException refused) {
            if (refused.kind() != ErrorKind.CLOSED) {
                throw refused;
            }
        }
        if (delivers()) {
            return;
        }
        boolean interrupted = false;
        while (true) {
            try {
                delivery.join();
                break;
            } catch (InterruptedException again) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
