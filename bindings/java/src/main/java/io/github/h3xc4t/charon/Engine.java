package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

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

    private record Chain(
            Engine engine, Native steps, List<Long> tags, List<Operation<?>> operations) {
        Chain(Engine engine, Native steps) {
            this(engine, steps, new ArrayList<>(), new ArrayList<>());
        }
    }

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

    /** The chain that a thread collects. */
    private static final ThreadLocal<@Nullable Chain> COLLECTING = new ThreadLocal<>();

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

    static CharonException failure(Native.Refused refused) {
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
        Chain chain = collected();
        if (chain != null) {
            var _ = chain.operations.add(operation);
        }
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
            Chain chain = collected();
            long number = use(api -> start.on(chain == null ? api : chain.steps, tag));
            if (chain != null) {
                var _ = chain.tags.add(tag);
            }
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

    /**
     * Runs operations one after another. The function starts them, and must not wait for them.
     *
     * <pre>{@code
     * var synced = engine.chain(() -> {
     *     var _ = file.write(data, 0);
     *     return file.sync();
     * });
     * }</pre>
     *
     * <p>They start when the function has returned. Each starts once the one before it has
     * completed in full. If one fails, is canceled or moves less than asked, the later ones fail
     * with {@link ErrorKind#CANCELED} and have no effect. If the engine refuses one, this throws
     * and nothing starts. Before they start, {@link Operation#cancel} does nothing.
     *
     * <p>A chain has up to 64 operations on open files, sockets, devices, memory and words, or on
     * paths. What opens, closes or passes a file cannot be in it, nor streams, processes and
     * computing.
     *
     * @return what the function returned
     */
    public <T extends @Nullable Object> T chain(Supplier<T> start) {
        if (COLLECTING.get() != null) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        Chain chain = new Chain(this, use(_ -> Native.chain()));
        CharonException refusal = new CharonException(ErrorKind.CANCELED, 0);
        boolean started = false;
        try {
            COLLECTING.set(chain);
            T result = start.get();
            submit(chain);
            started = true;
            return result;
        } catch (CharonException refused) {
            refusal = refused;
            throw refused;
        } finally {
            COLLECTING.remove();
            chain.steps.free();
            if (!started) {
                refuse(chain, refusal);
            }
        }
    }

    /** The chain of this engine that this thread collects. */
    private @Nullable Chain collected() {
        Chain chain = COLLECTING.get();
        return chain != null && chain.engine == this ? chain : null;
    }

    private void submit(Chain chain) {
        int count = chain.operations.size();
        long[] numbers = use(api -> api.submit(chain.steps, count));
        for (int step = 0; step < count; step++) {
            chain.operations.get(step).started(numbers[step]);
        }
    }

    private void refuse(Chain chain, CharonException refusal) {
        for (long tag : chain.tags) {
            Pending operation = pending.remove(tag);
            if (operation != null) {
                operation.lose.accept(refusal);
            }
        }
    }

    /**
     * Cancels the operation before it in a chain of two, unless that ends within the time. This one
     * completes if the time ran out, and fails with {@link ErrorKind#CANCELED} if not.
     *
     * <p>Only io_uring can do this, and not for each operation: {@link OpenFile#sync} is one that
     * it refuses.
     */
    public Operation<@Nullable Void> deadline(Duration duration) {
        long time = nanoseconds(duration);
        return act((api, tag) -> api.deadline(time, tag));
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

    /**
     * Encrypts data. The result is 16 bytes longer. Never use a nonce twice with one key. It has 12
     * bytes, and 24 for {@link Cipher#XCHACHA20_POLY1305}. The associated bytes, at most 64, are
     * only protected.
     */
    public Operation<byte[]> encrypt(
            Cipher cipher, byte[] key, byte[] nonce, byte[] data, byte[] associated) {
        return compute(
                Native.Function.ENCRYPT,
                input(cipher.number).key(key).nonce(nonce).data(data).associated(associated),
                Native.Completion::data);
    }

    /**
     * Decrypts what {@link #encrypt} gave. If anything was changed, it fails with {@link
     * ErrorKind#INVALID_DATA}.
     */
    public Operation<byte[]> decrypt(
            Cipher cipher, byte[] key, byte[] nonce, byte[] data, byte[] associated) {
        return compute(
                Native.Function.DECRYPT,
                input(cipher.number).key(key).nonce(nonce).data(data).associated(associated),
                Native.Completion::data);
    }

    /**
     * Computes a digest. The length, 1 to 64, is only for {@link Hash#BLAKE3_XOF}, {@link
     * Hash#SHAKE128} and {@link Hash#SHAKE256}, and else 0.
     */
    public Operation<byte[]> hash(Hash hash, byte[] data, int length) {
        return compute(
                Native.Function.HASH,
                input(hash.number).data(data).number(whole(length)),
                Native.Completion::data);
    }

    /** Computes a tag. Compare tags with {@link java.security.MessageDigest#isEqual}. */
    public Operation<byte[]> mac(Mac mac, byte[] key, byte[] data) {
        return compute(
                Native.Function.MAC,
                input(mac.number).key(key).data(data),
                Native.Completion::data);
    }

    /**
     * Derives a key of {@code length} bytes, at most 1024. The salt has at most 64 bytes and {@code
     * info} 128.
     */
    public Operation<byte[]> deriveKey(
            KeyDerivation derivation, byte[] key, byte[] salt, byte[] info, int length) {
        return compute(
                Native.Function.DERIVE_KEY,
                input(derivation.number).key(key).nonce(salt).info(info).number(whole(length)),
                Native.Completion::data);
    }

    /** Signs data with a secret key. ECDSA signatures are in DER. */
    public Operation<byte[]> sign(SignatureScheme scheme, SignatureKey key, byte[] data) {
        return compute(
                Native.Function.SIGN,
                input(scheme.number).key(key.bytes).der(key.der).data(data),
                Native.Completion::data);
    }

    /** Verifies a signature with a public key. It fails if the signature is wrong. */
    public Operation<@Nullable Void> verify(
            SignatureScheme scheme, SignatureKey key, byte[] data, byte[] signature) {
        return compute(
                Native.Function.VERIFY,
                input(scheme.number).key(key.bytes).der(key.der).data(data).signature(signature),
                done -> null);
    }

    /**
     * Agrees on a secret from the own secret key and the public key of the other side. Derive keys
     * from it. For {@link KeyExchange#ML_KEM_768}, {@code peer} is what the other side
     * encapsulated.
     */
    public Operation<byte[]> exchangeKey(KeyExchange exchange, byte[] secret, byte[] peer) {
        return compute(
                Native.Function.EXCHANGE_KEY,
                input(exchange.number).key(secret).data(peer),
                Native.Completion::data);
    }

    /**
     * Encrypts data for the owner of a public key. {@code info}, at most 128 bytes, and the
     * associated bytes, at most 64, are only bound to it.
     */
    public Operation<byte[]> seal(
            SealSuite suite, byte[] publicKey, byte[] data, byte[] info, byte[] associated) {
        return compute(
                Native.Function.SEAL,
                input(suite.number).key(publicKey).data(data).info(info).associated(associated),
                Native.Completion::data);
    }

    /**
     * Decrypts what {@link #seal} gave, with the same {@code info} and associated bytes. If
     * anything was changed, it fails.
     */
    public Operation<byte[]> unseal(
            SealSuite suite, byte[] secretKey, byte[] data, byte[] info, byte[] associated) {
        return compute(
                Native.Function.UNSEAL,
                input(suite.number).key(secretKey).data(data).info(info).associated(associated),
                Native.Completion::data);
    }

    /** Compresses data. The level 0 is the usual one. */
    public Operation<byte[]> compress(Compression format, byte[] data, int level) {
        return compute(
                Native.Function.COMPRESS,
                input(format.number).data(data).number(whole(level)),
                Native.Completion::data);
    }

    /**
     * Decompresses data. It fails if the result is longer than {@code most}, which is at most 64
     * MiB. 0 means 16 MiB and 100 times the input.
     */
    public Operation<byte[]> decompress(Compression format, byte[] data, int most) {
        return compute(
                Native.Function.DECOMPRESS,
                input(format.number).data(data).number(whole(most)),
                Native.Completion::data);
    }

    /**
     * Computes a checksum. It protects from accidents, not from attackers. The seed is for {@link
     * Checksum#XXHASH64} and {@link Checksum#XXH3_64}. Both are unsigned.
     */
    public Operation<Long> checksum(Checksum checksum, byte[] data, long seed) {
        return compute(
                Native.Function.CHECKSUM,
                input(checksum.number).data(data).number(seed),
                Native.Completion::value);
    }

    private static Native.Input input(int algorithm) {
        return new Native.Input(algorithm);
    }

    private static long whole(int value) {
        if (value < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return value;
    }

    // The library copies the input at once, and wipes its copies of keys, input and results of
    // cryptography. It cannot wipe the arrays of Java.
    private <T extends @Nullable Object> Operation<T> compute(
            Native.Function function, Native.Input input, Function<Native.Completion, T> result) {
        return run((api, tag) -> api.compute(function, input, tag), result);
    }

    /** Ends after the duration. A negative one is zero. */
    public Operation<@Nullable Void> sleep(Duration duration) {
        long time = nanoseconds(duration);
        return act((api, tag) -> api.sleep(time, tag));
    }

    private static long nanoseconds(Duration duration) {
        try {
            return Math.max(duration.toNanos(), 0);
        } catch (ArithmeticException tooLong) {
            return duration.isNegative() ? 0 : Long.MAX_VALUE;
        }
    }

    Operation<@Nullable Void> act(Start start) {
        return run(start, _ -> null);
    }

    /** Opens a file. The calling thread waits for the system to do so. */
    public OpenFile open(Path path, OpenMode first, OpenMode... more) {
        int flags = OpenMode.flags(first, more);
        return new OpenFile(this, use(api -> api.open(path.toString(), flags)));
    }

    /**
     * Creates a server end of a named pipe, whose name starts with {@code \\.\pipe\}. The modes are
     * {@link OpenMode#READ}, {@link OpenMode#WRITE} or both, and {@link OpenMode#EXCLUSIVE} to fail
     * if the pipe exists. Each server end serves one client at a time: {@link OpenFile#connectPipe}
     * waits for one, and {@link OpenFile#disconnectPipe} ends it. Clients of other computers are
     * refused, but every user of this one can read. Windows only.
     */
    public OpenFile pipeServer(String name, OpenMode first, OpenMode... more) {
        int flags = OpenMode.flags(first, more);
        return new OpenFile(this, use(api -> api.pipeServer(name, flags)));
    }

    /**
     * Waits until {@link #wakeWord} wakes the operation. Look at the word again afterwards. It
     * fails with {@link ErrorKind#WOULD_BLOCK} if the word is not {@code expected}, so a change
     * just before is not missed.
     *
     * <p>Without io_uring this needs {@link Quirk#POOL_MAY_WAIT}. Then each wait occupies a worker,
     * a cancellation cannot end it once it runs, and {@link #close} waits until it is woken.
     */
    public Operation<@Nullable Void> waitWord(Word word, int expected) {
        return act((api, tag) -> api.waitWord(word.word, expected, tag));
    }

    /**
     * Wakes up to {@code most} waits for the word, the oldest first, and gives how many it woke.
     */
    public Operation<Integer> wakeWord(Word word, int most) {
        return run(
                (api, tag) -> api.wakeWord(word.word, most, tag),
                completion -> (int) completion.value());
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
        return socket(family, kind, List.of(), options);
    }

    /**
     * Creates a socket with settings, each of which may occur once. They are set before anything
     * else can use the socket, and if one fails there is none.
     */
    public Operation<Socket> socket(
            Address.Family family,
            SocketKind kind,
            List<SocketSetting> settings,
            SocketOption... options) {
        int flags = 0;
        for (SocketOption option : options) {
            flags |= option.flag;
        }
        int all = flags;
        List<Native.SocketOption> raw = settings.stream().map(setting -> setting.raw).toList();
        return run(
                (api, tag) ->
                        raw.isEmpty()
                                ? api.socket(family.number, kind.number, all, tag)
                                : api.socket(family.number, kind.number, all, raw, tag),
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
