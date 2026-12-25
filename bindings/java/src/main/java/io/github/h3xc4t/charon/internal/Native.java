package io.github.h3xc4t.charon.internal;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/**
 * An engine of the library.
 *
 * <p>Any thread may call these methods, but none may run during or after {@link #free}.
 */
@SuppressWarnings("restricted") // This class is the boundary to the C API.
public final class Native {
    /** The file's own position, instead of an offset. */
    public static final long CURRENT_POSITION = -1;

    /** The value of {@link Completion#outcome} for success. */
    public static final int COMPLETED = 1;

    /** The value of {@link Completion#outcome} for a canceled operation. */
    public static final int CANCELED = 2;

    private static final long FOREVER = -1;
    private static final int ABI_VERSION = 2;
    private static final int KIND_UNSUPPORTED = 10;

    private static final StructLayout STATUS =
            MemoryLayout.structLayout(JAVA_INT.withName("kind"), JAVA_INT.withName("os_code"));
    private static final StructLayout CONFIG =
            MemoryLayout.structLayout(
                    JAVA_INT.withName("size"),
                    JAVA_INT.withName("capacity"),
                    JAVA_INT.withName("workers"),
                    JAVA_INT.withName("flags"));
    private static final StructLayout COMPLETION =
            MemoryLayout.structLayout(
                    JAVA_LONG.withName("operation"),
                    JAVA_LONG.withName("tag"),
                    JAVA_LONG.withName("value"),
                    JAVA_LONG.withName("second"),
                    ADDRESS.withName("data"),
                    JAVA_LONG.withName("data_len"),
                    ADDRESS.withName("buffer"),
                    JAVA_INT.withName("outcome"),
                    JAVA_INT.withName("effect"),
                    JAVA_INT.withName("transferred"),
                    JAVA_INT.withName("lost"),
                    STATUS.withName("error"));

    private static final SymbolLookup LIBRARY = library();
    private static final MethodHandle ENGINE_NEW = call("charon_engine_new", ADDRESS, ADDRESS);
    private static final MethodHandle SHUTDOWN = call("charon_engine_shutdown", ADDRESS);
    private static final MethodHandle SUPPORTS =
            call("charon_engine_supports", ADDRESS, ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle OPEN =
            call("charon_file_open", ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS);
    private static final MethodHandle CLOSE = call("charon_file_close", ADDRESS, JAVA_LONG);
    private static final MethodHandle READ =
            call("charon_read", ADDRESS, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, ADDRESS);
    private static final MethodHandle WRITE =
            call(
                    "charon_write",
                    ADDRESS,
                    JAVA_LONG,
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    JAVA_LONG,
                    ADDRESS);
    private static final MethodHandle SLEEP =
            call("charon_sleep", ADDRESS, JAVA_LONG, JAVA_LONG, ADDRESS);
    private static final MethodHandle CANCEL = call("charon_cancel", ADDRESS, JAVA_LONG);
    private static final MethodHandle WAIT = call("charon_wait", ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle ENGINE_FREE =
            handle("charon_engine_free", FunctionDescriptor.ofVoid(ADDRESS));
    private static final MethodHandle COMPLETION_FREE =
            handle("charon_completion_free", FunctionDescriptor.ofVoid(ADDRESS));
    private static final MethodHandle ABI = handle("charon_abi_version", FunctionDescriptor.of(JAVA_INT));

    private final MemorySegment engine;

    private Native(MemorySegment engine) {
        this.engine = engine;
    }

    /** A call was refused, or the engine has ended. */
    public static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;

        /** The number of the kind of error. */
        public final int kind;

        /** The code of the system, or 0. */
        public final int osCode;

        Refused(int kind, int osCode) {
            super(null, null, false, false);
            this.kind = kind;
            this.osCode = osCode;
        }
    }

    /** The place for one completion after the other. For one thread. */
    public static final class Completion {
        private final MemorySegment raw;

        /** A place that lives as long as the arena. */
        public Completion(Arena arena) {
            raw = arena.allocate(COMPLETION);
        }

        private int number(String name) {
            return raw.get(JAVA_INT, COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement(name)));
        }

        /** The tag of the operation. */
        public long tag() {
            return raw.get(JAVA_LONG, COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("tag")));
        }

        /** How it ended. */
        public int outcome() {
            return number("outcome");
        }

        /** What it did although it did not complete. */
        public int effect() {
            return number("effect");
        }

        /** Bytes that moved. */
        public int transferred() {
            return number("transferred");
        }

        /** Bytes that are gone. */
        public int lost() {
            return number("lost");
        }

        /** The number of the kind of error. */
        public int kind() {
            return number("error");
        }

        /** The code of the system, or 0. */
        public int osCode() {
            long error = COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("error"));
            return raw.get(JAVA_INT, error + JAVA_INT.byteSize());
        }

        /** A copy of the bytes that were read. */
        public byte[] data() {
            long length =
                    raw.get(
                            JAVA_LONG,
                            COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("data_len")));
            MemorySegment data =
                    raw.get(ADDRESS, COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("data")));
            return length == 0 ? new byte[0] : data.reinterpret(length).toArray(JAVA_BYTE);
        }

        /** Gives the memory of the completion back. */
        public void release() {
            try {
                COMPLETION_FREE.invokeExact(raw);
            } catch (Throwable error) {
                throw unexpected(error);
            }
        }
    }

    private static SymbolLookup library() {
        String path = System.getProperty("charon.library");
        if (path != null) {
            return SymbolLookup.libraryLookup(Path.of(path), Arena.global());
        }
        System.loadLibrary("charon_c");
        return SymbolLookup.loaderLookup();
    }

    private static MethodHandle handle(String name, FunctionDescriptor type) {
        return Linker.nativeLinker().downcallHandle(LIBRARY.findOrThrow(name), type);
    }

    private static MethodHandle call(String name, ValueLayout... arguments) {
        return handle(name, FunctionDescriptor.of(STATUS, arguments));
    }

    /** The handles throw nothing themselves, so this is a mistake in this class. */
    private static AssertionError unexpected(Throwable error) {
        return new AssertionError("a call into charon", error);
    }

    private static void check(MemorySegment status) throws Refused {
        int kind = status.get(JAVA_INT, 0);
        if (kind != 0) {
            throw new Refused(kind, status.get(JAVA_INT, JAVA_INT.byteSize()));
        }
    }

    /** Starts an engine. */
    public static Native start(int capacity, int workers) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            if ((int) ABI.invokeExact() != ABI_VERSION) {
                throw new Refused(KIND_UNSUPPORTED, 0);
            }
            MemorySegment config =
                    arena.allocateFrom(JAVA_INT, (int) CONFIG.byteSize(), capacity, workers, 0);
            MemorySegment made = arena.allocate(ADDRESS);
            check((MemorySegment) ENGINE_NEW.invokeExact((SegmentAllocator) arena, config, made));
            return new Native(made.get(ADDRESS, 0));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Cancels what runs and accepts nothing more. */
    public void shutdown() throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            check((MemorySegment) SHUTDOWN.invokeExact((SegmentAllocator) arena, engine));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Releases the engine. */
    public void free() {
        try (Arena arena = Arena.ofConfined()) {
            ENGINE_FREE.invokeExact(arena.allocateFrom(ADDRESS, engine));
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Whether the engine runs an operation. */
    public boolean supports(String name) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment text = text(arena, name);
            MemorySegment yes = arena.allocate(JAVA_BYTE);
            check(
                    (MemorySegment)
                            SUPPORTS.invokeExact(
                                    (SegmentAllocator) arena, engine, text, text.byteSize(), yes));
            return yes.get(JAVA_BYTE, 0) != 0;
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Opens a file and returns its number. */
    public long open(String path, int flags) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment text = text(arena, path);
            MemorySegment file = arena.allocate(JAVA_LONG);
            check(
                    (MemorySegment)
                            OPEN.invokeExact(
                                    (SegmentAllocator) arena,
                                    engine,
                                    text,
                                    text.byteSize(),
                                    flags,
                                    file));
            return file.get(JAVA_LONG, 0);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Closes a file. */
    public void close(long file) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            check((MemorySegment) CLOSE.invokeExact((SegmentAllocator) arena, engine, file));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts to read and returns the number of the operation. */
    public long read(long file, long offset, int size, long tag) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment operation = arena.allocate(JAVA_LONG);
            check(
                    (MemorySegment)
                            READ.invokeExact(
                                    (SegmentAllocator) arena,
                                    engine,
                                    file,
                                    offset,
                                    (long) size,
                                    tag,
                                    operation));
            return operation.get(JAVA_LONG, 0);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts to write a copy of the data and returns the number of the operation. */
    public long write(long file, long offset, byte[] data, long tag) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment operation = arena.allocate(JAVA_LONG);
            check(
                    (MemorySegment)
                            WRITE.invokeExact(
                                    (SegmentAllocator) arena,
                                    engine,
                                    file,
                                    offset,
                                    arena.allocateFrom(JAVA_BYTE, data),
                                    (long) data.length,
                                    tag,
                                    operation));
            return operation.get(JAVA_LONG, 0);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts a timer and returns the number of the operation. */
    public long sleep(long nanoseconds, long tag) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment operation = arena.allocate(JAVA_LONG);
            check(
                    (MemorySegment)
                            SLEEP.invokeExact(
                                    (SegmentAllocator) arena, engine, nanoseconds, tag, operation));
            return operation.get(JAVA_LONG, 0);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Asks to stop an operation. */
    public void cancel(long operation) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            check((MemorySegment) CANCEL.invokeExact((SegmentAllocator) arena, engine, operation));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Waits for the next completion. A refusal means that none comes any more. */
    public void await(Completion completion) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            check(
                    (MemorySegment)
                            WAIT.invokeExact(
                                    (SegmentAllocator) arena, engine, FOREVER, completion.raw));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** The bytes of a text without a zero at the end, because the library takes a length. */
    private static MemorySegment text(Arena arena, String text) {
        return arena.allocateFrom(JAVA_BYTE, text.getBytes(StandardCharsets.UTF_8));
    }
}
