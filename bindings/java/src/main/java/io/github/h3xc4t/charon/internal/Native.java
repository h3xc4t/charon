package io.github.h3xc4t.charon.internal;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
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
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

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

    private static final int CARRIES_PARTS = 5;
    private static final long FOREVER = -1;
    private static final int ABI_VERSION = 3;
    private static final int KIND_UNSUPPORTED = 10;
    private static final int KIND_INVALID_INPUT = 8;

    private static final StructLayout STATUS =
            MemoryLayout.structLayout(JAVA_INT.withName("kind"), JAVA_INT.withName("os_code"));
    private static final StructLayout CONFIG =
            MemoryLayout.structLayout(
                    JAVA_INT.withName("size"),
                    JAVA_INT.withName("capacity"),
                    JAVA_INT.withName("workers"),
                    JAVA_INT.withName("quirks"),
                    JAVA_INT.withName("backends"),
                    JAVA_INT.withName("ring_entries"),
                    JAVA_INT.withName("elastic_workers"),
                    JAVA_INT.withName("elastic_idle_ms"),
                    JAVA_INT.withName("release_grace_ms"),
                    JAVA_INT.withName("stream_buffers"),
                    JAVA_INT.withName("stream_buffer_size"));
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
                    STATUS.withName("error"),
                    JAVA_INT.withName("carries"),
                    JAVA_INT.withName("more"));

    private static final StructLayout METADATA =
            MemoryLayout.structLayout(
                    JAVA_INT.withName("known"),
                    JAVA_INT.withName("kind"),
                    JAVA_INT.withName("permissions"),
                    JAVA_INT.withName("links"),
                    JAVA_LONG.withName("size"),
                    JAVA_LONG.withName("inode"),
                    JAVA_LONG.withName("modified_seconds"),
                    JAVA_INT.withName("modified_nanoseconds"),
                    JAVA_INT.withName("reserved"));

    private static final SymbolLookup LIBRARY = library();
    private static final MethodHandle ENGINE_NEW = call("charon_engine_new", ADDRESS, ADDRESS);
    private static final MethodHandle SHUTDOWN = call("charon_engine_shutdown", ADDRESS);
    private static final MethodHandle SUPPORTS =
            call("charon_engine_supports", ADDRESS, ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle OPEN =
            call("charon_file_open", ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS);
    private static final MethodHandle CLOSE = call("charon_file_close", ADDRESS, JAVA_LONG);
    private static final MethodHandle READ = start("charon_read", JAVA_LONG, JAVA_LONG, JAVA_LONG);
    private static final MethodHandle WRITE =
            start("charon_write", JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final StructLayout PART =
            MemoryLayout.structLayout(ADDRESS.withName("data"), JAVA_LONG.withName("len"));
    private static final MethodHandle READ_VECTORED =
            start("charon_read_vectored", JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle WRITE_VECTORED =
            start("charon_write_vectored", JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle COPY_RANGE =
            start("charon_copy_range", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle SPLICE =
            start("charon_splice", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle TRANSFER =
            start("charon_transfer", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle TEE = start("charon_tee", JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle PIPE = start("charon_pipe");
    private static final StructLayout COMMAND =
            MemoryLayout.structLayout(
                    ADDRESS.withName("program"),
                    JAVA_LONG.withName("program_len"),
                    ADDRESS.withName("arguments"),
                    JAVA_LONG.withName("arguments_len"),
                    ADDRESS.withName("environment"),
                    JAVA_LONG.withName("environment_len"),
                    ADDRESS.withName("directory"),
                    JAVA_LONG.withName("directory_len"),
                    JAVA_LONG.withName("input"),
                    JAVA_LONG.withName("output"),
                    JAVA_LONG.withName("error"),
                    JAVA_INT.withName("flags"),
                    MemoryLayout.paddingLayout(4));
    private static final MethodHandle SPAWN = start("charon_spawn", ADDRESS);
    private static final MethodHandle WAIT_CHILD = start("charon_wait_child", JAVA_LONG, JAVA_INT);
    private static final MethodHandle CHILD_SIGNAL =
            call("charon_child_signal", ADDRESS, JAVA_LONG, JAVA_INT);
    private static final StructLayout INPUT =
            MemoryLayout.structLayout(
                    JAVA_INT.withName("algorithm"),
                    JAVA_INT.withName("key_format"),
                    JAVA_LONG.withName("number"),
                    MemoryLayout.sequenceLayout(6, PART).withName("parts"));
    private static final MethodHandle RESERVE =
            call("charon_reserve", ADDRESS, JAVA_LONG, JAVA_INT, JAVA_INT, ADDRESS);
    private static final MethodHandle COMMIT =
            start("charon_commit", JAVA_LONG, JAVA_INT, JAVA_INT);
    private static final MethodHandle DECOMMIT =
            start("charon_decommit", JAVA_LONG, JAVA_INT, JAVA_INT);
    private static final MethodHandle MAP =
            start("charon_map", JAVA_LONG, JAVA_INT, JAVA_INT, JAVA_LONG, JAVA_LONG);
    private static final MethodHandle UNMAP = start("charon_unmap", JAVA_LONG, JAVA_INT, JAVA_INT);
    private static final MethodHandle ADVISE_MEMORY =
            start("charon_advise_memory", JAVA_LONG, JAVA_INT, JAVA_INT);
    private static final MethodHandle WRITE_MEMORY =
            start("charon_write_memory", JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG);
    private static final MethodHandle READ_MEMORY =
            start("charon_read_memory", JAVA_LONG, JAVA_INT, JAVA_LONG);
    private static final MethodHandle READ_TO_MEMORY =
            start("charon_read_to_memory", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle WRITE_FROM_MEMORY =
            start("charon_write_from_memory", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT, JAVA_LONG);
    private static final MethodHandle CHILD_RELEASE =
            call("charon_child_release", ADDRESS, JAVA_LONG);
    private static final MethodHandle RESOLVE =
            start("charon_resolve", ADDRESS, JAVA_LONG, JAVA_INT, JAVA_INT);
    private static final MethodHandle SEND_ZERO_COPY =
            start("charon_send_zero_copy", JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle SEND_TO_ZERO_COPY =
            start("charon_send_to_zero_copy", JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle SEND_TO =
            start("charon_send_to", JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle RECEIVE_FROM =
            start("charon_receive_from", JAVA_LONG, JAVA_LONG);
    private static final MethodHandle SET_OPTION =
            start("charon_set_option", JAVA_LONG, JAVA_INT, JAVA_LONG);
    private static final MethodHandle SET_OPTION_NAME =
            start("charon_set_option_name", JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG);
    private static final MethodHandle ADDRESS_OF =
            call("charon_completion_address", ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle SEND_FILES =
            start("charon_send_files", JAVA_LONG, JAVA_BYTE, ADDRESS, JAVA_LONG);
    private static final MethodHandle RECEIVE_FILES =
            start("charon_receive_files", JAVA_LONG, JAVA_LONG);
    private static final MethodHandle FILE_OF =
            call("charon_completion_file", ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle DIRECT_ALIGNMENT =
            call("charon_direct_alignment", ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle PART_OF =
            handle(
                    "charon_completion_part",
                    FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
    private static final int MAX_NAME = 108;
    private static final long ADDRESS_BYTES = 20;
    private static final StructLayout ADDRESS_RECORD =
            MemoryLayout.structLayout(
                    MemoryLayout.sequenceLayout(5, JAVA_INT),
                    MemoryLayout.sequenceLayout(MAX_NAME, JAVA_BYTE));
    private static final MethodHandle SOCKET = start("charon_socket", JAVA_INT, JAVA_INT, JAVA_INT);
    private static final StructLayout DATAGRAM =
            MemoryLayout.structLayout(
                    JAVA_LONG.withName("timestamp"),
                    MemoryLayout.sequenceLayout(7, JAVA_INT),
                    ADDRESS_RECORD.withName("destination"),
                    MemoryLayout.paddingLayout(4));
    private static final StructLayout SEND_DETAILS =
            MemoryLayout.structLayout(
                    JAVA_LONG.withName("transmit_time"),
                    MemoryLayout.sequenceLayout(3, JAVA_INT),
                    ADDRESS_RECORD.withName("source"),
                    MemoryLayout.paddingLayout(4));
    private static final MethodHandle DATAGRAM_OF =
            call("charon_completion_datagram", ADDRESS, ADDRESS);
    private static final MethodHandle SEND_MESSAGE =
            start("charon_send_message", JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS);
    private static final MethodHandle RECEIVE_TRANSMIT_REPORT =
            start("charon_receive_transmit_report", JAVA_LONG);
    private static final StructLayout SOCKET_OPTION =
            MemoryLayout.structLayout(
                    JAVA_INT.withName("option"),
                    MemoryLayout.paddingLayout(4),
                    JAVA_LONG.withName("value"),
                    ADDRESS.withName("bytes"),
                    JAVA_LONG.withName("len"));
    private static final MethodHandle SOCKET_WITH_OPTIONS =
            start("charon_socket_with_options", JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS, JAVA_LONG);
    private static final MethodHandle BIND = start("charon_bind", JAVA_LONG, ADDRESS);
    private static final MethodHandle LISTEN = start("charon_listen", JAVA_LONG, JAVA_INT);
    private static final MethodHandle ACCEPT = start("charon_accept", JAVA_LONG);
    private static final MethodHandle ACCEPT_STREAM =
            start("charon_accept_stream", JAVA_LONG, JAVA_INT);
    private static final MethodHandle RECEIVE_STREAM =
            start("charon_receive_stream", JAVA_LONG, JAVA_INT);
    private static final MethodHandle READ_STREAM =
            start("charon_read_stream", JAVA_LONG, JAVA_INT);
    private static final MethodHandle STREAM_CREDIT =
            call("charon_stream_credit", ADDRESS, JAVA_LONG, JAVA_INT);
    private static final MethodHandle CONNECT = start("charon_connect", JAVA_LONG, ADDRESS);
    private static final MethodHandle RECEIVE = start("charon_receive", JAVA_LONG, JAVA_LONG);
    private static final MethodHandle SEND = start("charon_send", JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle SHUTDOWN_SOCKET =
            start("charon_shutdown", JAVA_LONG, JAVA_INT);
    private static final MethodHandle PIPE_SERVER =
            call("charon_pipe_server", ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS);
    private static final MethodHandle WORD_NEW = call("charon_word_new", JAVA_INT, ADDRESS);
    private static final MethodHandle WORD_FREE =
            handle("charon_word_free", FunctionDescriptor.ofVoid(ADDRESS));
    private static final MethodHandle WORD_LOAD = call("charon_word_load", ADDRESS, ADDRESS);
    private static final MethodHandle WORD_STORE = call("charon_word_store", ADDRESS, JAVA_INT);
    private static final MethodHandle WORD_ADD =
            call("charon_word_add", ADDRESS, JAVA_INT, ADDRESS);
    private static final MethodHandle WORD_WAIT = start("charon_word_wait", ADDRESS, JAVA_INT);
    private static final MethodHandle WORD_WAKE = start("charon_word_wake", ADDRESS, JAVA_INT);
    private static final MethodHandle SERIAL_CONFIGURE =
            start("charon_serial_configure", JAVA_LONG, ADDRESS);
    private static final MethodHandle I2C_SELECT = start("charon_i2c_select", JAVA_LONG, JAVA_BYTE);
    private static final MethodHandle FCNTL = start("charon_fcntl", JAVA_LONG, JAVA_INT, ADDRESS);
    private static final MethodHandle UNSAFE_FCNTL =
            start(
                    "charon_unsafe_fcntl",
                    JAVA_LONG,
                    JAVA_INT,
                    JAVA_INT,
                    JAVA_INT,
                    ADDRESS,
                    JAVA_LONG);
    private static final MethodHandle UNSAFE_IOCTL =
            start(
                    "charon_unsafe_ioctl",
                    JAVA_LONG,
                    JAVA_LONG,
                    JAVA_INT,
                    JAVA_INT,
                    ADDRESS,
                    JAVA_LONG);
    private static final MethodHandle UNSAFE_URING_COMMAND =
            start(
                    "charon_unsafe_uring_command",
                    JAVA_LONG,
                    JAVA_INT,
                    ADDRESS,
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG);
    private static final MethodHandle I2C_TRANSFER =
            start("charon_i2c_transfer", JAVA_LONG, JAVA_INT, JAVA_BYTE, JAVA_SHORT);
    private static final MethodHandle POLL = start("charon_poll", JAVA_LONG, JAVA_INT);
    private static final MethodHandle SOCKET_ADDRESS =
            call("charon_socket_address", ADDRESS, JAVA_LONG, JAVA_INT, ADDRESS);
    private static final MethodHandle SLEEP = start("charon_sleep", JAVA_LONG);
    private static final MethodHandle OPEN_AT =
            start("charon_open", JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_INT);
    private static final MethodHandle CLOSE_ASYNC = start("charon_close", JAVA_LONG);
    private static final MethodHandle STAT =
            start("charon_stat", JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_INT);
    private static final MethodHandle SYNC = start("charon_sync", JAVA_LONG, JAVA_INT);
    private static final MethodHandle SYNC_RANGE =
            start("charon_sync_range", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle ALLOCATE =
            start("charon_allocate", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle TRUNCATE = start("charon_truncate", JAVA_LONG, JAVA_LONG);
    private static final MethodHandle ADVISE =
            start("charon_advise", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle CREATE_DIRECTORY =
            start("charon_create_directory", JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle REMOVE_FILE =
            start("charon_remove_file", JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle REMOVE_DIRECTORY =
            start("charon_remove_directory", JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle RENAME =
            start("charon_rename", JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle SYMLINK =
            start("charon_symlink", ADDRESS, JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
    private static final MethodHandle LINK =
            start(
                    "charon_link",
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    JAVA_INT);
    private static final MethodHandle GET_ATTRIBUTE =
            start(
                    "charon_get_attribute",
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    JAVA_LONG);
    private static final MethodHandle SET_ATTRIBUTE =
            start(
                    "charon_set_attribute",
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    ADDRESS,
                    JAVA_LONG,
                    JAVA_INT);
    private static final MethodHandle LOCK =
            start("charon_lock", JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_INT);
    private static final MethodHandle UNLOCK =
            start("charon_unlock", JAVA_LONG, JAVA_LONG, JAVA_LONG);
    private static final MethodHandle METADATA_OF =
            call("charon_completion_metadata", ADDRESS, ADDRESS);
    private static final MethodHandle CHAIN_NEW = call("charon_chain_new", ADDRESS);
    private static final MethodHandle CHAIN_SUBMIT =
            call("charon_chain_submit", ADDRESS, ADDRESS, ADDRESS, JAVA_LONG);
    private static final MethodHandle DEADLINE = start("charon_deadline", JAVA_LONG);
    private static final MethodHandle CANCEL = call("charon_cancel", ADDRESS, JAVA_LONG);
    private static final MethodHandle WAIT = call("charon_wait", ADDRESS, JAVA_LONG, ADDRESS);
    private static final MethodHandle ENGINE_FREE =
            handle("charon_engine_free", FunctionDescriptor.ofVoid(ADDRESS));
    private static final MethodHandle COMPLETION_FREE =
            handle("charon_completion_free", FunctionDescriptor.ofVoid(ADDRESS));
    private static final MethodHandle ABI =
            handle("charon_abi_version", FunctionDescriptor.of(JAVA_INT));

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

    /**
     * The fields of the C record.
     *
     * @param known which fields the system told, by bit
     * @param kind the kind of file
     * @param permissions the permission bits
     * @param links the number of names
     * @param size the size in bytes
     * @param inode the number of the file
     * @param seconds the time of the last change
     * @param nanoseconds the rest of that time
     */
    public record Found(
            int known,
            int kind,
            int permissions,
            int links,
            long size,
            long inode,
            long seconds,
            int nanoseconds) {
        /** Whether the system told the field with this bit. */
        public boolean has(int bit) {
            return (known & bit) != 0;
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
            return raw.get(
                    JAVA_INT, COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement(name)));
        }

        /** The tag of the operation. */
        public long tag() {
            return raw.get(
                    JAVA_LONG, COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("tag")));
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
                            COMPLETION.byteOffset(
                                    MemoryLayout.PathElement.groupElement("data_len")));
            MemorySegment data =
                    raw.get(
                            ADDRESS,
                            COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("data")));
            return length == 0 ? new byte[0] : data.reinterpret(length).toArray(JAVA_BYTE);
        }

        /** A copy of the parts of a vectored read. */
        public List<byte[]> parts() {
            long count = number("carries") == CARRIES_PARTS ? second() : 0;
            List<byte[]> parts = new ArrayList<>();
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment length = arena.allocate(JAVA_LONG);
                for (long index = 0; index < count; index++) {
                    MemorySegment data = (MemorySegment) PART_OF.invokeExact(raw, index, length);
                    long size = length.get(JAVA_LONG, 0);
                    var _ =
                            parts.add(
                                    size == 0
                                            ? new byte[0]
                                            : data.reinterpret(size).toArray(JAVA_BYTE));
                }
            } catch (Throwable error) {
                throw unexpected(error);
            }
            return parts;
        }

        /** Whether the operation is a stream that goes on. */
        public boolean more() {
            return number("more") != 0;
        }

        /** The number of the file that was opened, or 0. */
        public long value() {
            return raw.get(
                    JAVA_LONG,
                    COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("value")));
        }

        /** The end of a pipe to write, or a count. */
        public long second() {
            return raw.get(
                    JAVA_LONG,
                    COMPLETION.byteOffset(MemoryLayout.PathElement.groupElement("second")));
        }

        /** The addresses that a lookup found, or the sender of a datagram if the system told. */
        public List<Address> addresses() {
            List<Address> found = new ArrayList<>();
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment place = arena.allocate(ADDRESS_RECORD);
                while (true) {
                    MemorySegment status =
                            (MemorySegment)
                                    ADDRESS_OF.invokeExact(
                                            (SegmentAllocator) arena,
                                            raw,
                                            (long) found.size(),
                                            place);
                    if (status.get(JAVA_INT, 0) != 0) {
                        return found;
                    }
                    var _ = found.add(taken(place));
                }
            } catch (Throwable error) {
                throw unexpected(error);
            }
        }

        /** What a socket reports of a datagram. */
        public Details datagram() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment found = arena.allocate(DATAGRAM);
                check(
                        (MemorySegment)
                                DATAGRAM_OF.invokeExact((SegmentAllocator) arena, raw, found));
                return new Details(
                        found.get(JAVA_LONG, 0),
                        found.get(JAVA_INT, 8),
                        found.get(JAVA_INT, 12),
                        found.get(JAVA_INT, 16),
                        found.get(JAVA_INT, 20),
                        found.get(JAVA_INT, 24),
                        found.get(JAVA_INT, 28),
                        found.get(JAVA_INT, 32),
                        taken(found.asSlice(36, ADDRESS_RECORD)));
            } catch (Throwable error) {
                throw unexpected(error);
            }
        }

        /** The numbers of the files that a message brought. */
        public List<Long> files() {
            List<Long> found = new ArrayList<>();
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment number = arena.allocate(JAVA_LONG);
                while (true) {
                    MemorySegment status =
                            (MemorySegment)
                                    FILE_OF.invokeExact(
                                            (SegmentAllocator) arena,
                                            raw,
                                            (long) found.size(),
                                            number);
                    if (status.get(JAVA_INT, 0) != 0) {
                        return found;
                    }
                    var _ = found.add(number.get(JAVA_LONG, 0));
                }
            } catch (Throwable error) {
                throw unexpected(error);
            }
        }

        /** What {@link Native#stat} found. */
        public Found metadata() {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment found = arena.allocate(METADATA);
                check(
                        (MemorySegment)
                                METADATA_OF.invokeExact((SegmentAllocator) arena, raw, found));
                return new Found(
                        found.get(JAVA_INT, 0),
                        found.get(JAVA_INT, 4),
                        found.get(JAVA_INT, 8),
                        found.get(JAVA_INT, 12),
                        found.get(JAVA_LONG, 16),
                        found.get(JAVA_LONG, 24),
                        found.get(JAVA_LONG, 32),
                        found.get(JAVA_INT, 40));
            } catch (Throwable error) {
                throw unexpected(error);
            }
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
        String name = System.mapLibraryName("charon_c");
        try (InputStream packed =
                Native.class.getResourceAsStream("/charon-native/" + platform() + "/" + name)) {
            if (packed != null) {
                Path directory = Files.createTempDirectory("charon");
                Path file = directory.resolve(name);
                // The last one registered goes first.
                directory.toFile().deleteOnExit();
                file.toFile().deleteOnExit();
                var _ = Files.copy(packed, file);
                return SymbolLookup.libraryLookup(file, Arena.global());
            }
        } catch (IOException error) {
            throw new UncheckedIOException(error);
        }
        System.loadLibrary("charon_c");
        return SymbolLookup.loaderLookup();
    }

    /** The directory of this system in a published jar, such as {@code linux-x64}. */
    private static String platform() {
        String system = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String name =
                system.startsWith("mac")
                        ? "darwin"
                        : system.startsWith("windows")
                                ? "win32"
                                : musl() ? "linux-musl" : system.replace(" ", "");
        String machine = System.getProperty("os.arch");
        return switch (machine) {
            case "aarch64" -> name + "-arm64";
            case "amd64", "x86_64" -> name + "-x64";
            default -> name + "-" + machine;
        };
    }

    /** Whether this process runs on the C library musl, whose loader is then mapped into it. */
    private static boolean musl() {
        try (Stream<String> maps =
                Files.lines(Path.of("/proc/self/maps"), StandardCharsets.ISO_8859_1)) {
            return maps.anyMatch(line -> line.contains("/ld-musl-"));
        } catch (IOException | UncheckedIOException error) {
            return false;
        }
    }

    private static MethodHandle handle(String name, FunctionDescriptor type) {
        return Linker.nativeLinker().downcallHandle(LIBRARY.findOrThrow(name), type);
    }

    private static MethodHandle call(String name, ValueLayout... arguments) {
        return handle(name, FunctionDescriptor.of(STATUS, arguments));
    }

    /** A function that takes the engine, the arguments, a tag, and the place for the operation. */
    private static MethodHandle start(String name, ValueLayout... arguments) {
        ValueLayout[] all = new ValueLayout[arguments.length + 3];
        all[0] = ADDRESS;
        System.arraycopy(arguments, 0, all, 1, arguments.length);
        all[arguments.length + 1] = JAVA_LONG;
        all[arguments.length + 2] = ADDRESS;
        return call(name, all);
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

    /** Starts an engine with the members of {@code charon_config} after its size. */
    public static Native start(int[] settings) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            if ((int) ABI.invokeExact() != ABI_VERSION) {
                throw new Refused(KIND_UNSUPPORTED, 0);
            }
            MemorySegment config = arena.allocate(CONFIG);
            config.set(JAVA_INT, 0, (int) CONFIG.byteSize());
            MemorySegment.copy(settings, 0, config, JAVA_INT, JAVA_INT.byteSize(), settings.length);
            MemorySegment made = arena.allocate(ADDRESS);
            check((MemorySegment) ENGINE_NEW.invokeExact((SegmentAllocator) arena, config, made));
            return new Native(made.get(ADDRESS, 0));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Creates a chain, which takes operations like an engine, but starts none. */
    public static Native chain() throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment made = arena.allocate(ADDRESS);
            check((MemorySegment) CHAIN_NEW.invokeExact((SegmentAllocator) arena, made));
            return new Native(made.get(ADDRESS, 0));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts the operations of a chain, which are this many, and gives their numbers. */
    public long[] submit(Native chain, int count) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment numbers = arena.allocate(JAVA_LONG, count);
            check(
                    (MemorySegment)
                            CHAIN_SUBMIT.invokeExact(
                                    (SegmentAllocator) arena,
                                    engine,
                                    chain.engine,
                                    numbers,
                                    (long) count));
            return numbers.toArray(JAVA_LONG);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Bounds the operation before it in a chain. */
    public long deadline(long nanoseconds, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        DEADLINE.invokeExact(
                                (SegmentAllocator) arena, engine, nanoseconds, tag, operation));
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
        return open(OPEN, path, flags);
    }

    private long open(MethodHandle function, String path, int flags) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment text = text(arena, path);
            MemorySegment file = arena.allocate(JAVA_LONG);
            check(
                    (MemorySegment)
                            function.invokeExact(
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

    /**
     * What to start. Each argument and variable ends with a zero byte.
     *
     * @param program a path
     * @param arguments those after the program's own name
     * @param environment each as NAME=value
     * @param inherit whether the child gets the variables of this process too
     * @param directory where it starts, or nothing
     * @param files the standard input, output and error, or 0
     */
    @SuppressWarnings("ArrayRecordComponent") // It only carries the numbers here.
    public record Command(
            String program,
            String arguments,
            String environment,
            boolean inherit,
            String directory,
            long[] files) {}

    /** Starts to start a program. */
    public long spawn(Command command, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment raw = arena.allocate(COMMAND);
            String[] texts = {
                command.program(), command.arguments(), command.environment(), command.directory()
            };
            for (int index = 0; index < texts.length; index++) {
                MemorySegment text = text(arena, texts[index]);
                raw.set(ADDRESS, index * 16L, text);
                raw.set(JAVA_LONG, index * 16L + 8, text.byteSize());
            }
            MemorySegment.copy(command.files(), 0, raw, JAVA_LONG, 64, 3);
            raw.set(JAVA_INT, 88, command.inherit() ? 1 : 0);
            return (MemorySegment)
                    SPAWN.invokeExact((SegmentAllocator) arena, engine, raw, tag, operation);
        });
    }

    /** Starts to wait for a child. */
    public long waitChild(long child, boolean observe, long tag) throws Refused {
        int flags = observe ? 1 : 0;
        return start((arena, operation) ->
                (MemorySegment)
                        WAIT_CHILD.invokeExact(
                                (SegmentAllocator) arena, engine, child, flags, tag, operation));
    }

    /** Reserves address space and returns its number. */
    public long reserve(long granule, int count, boolean files) throws Refused {
        int kind = files ? 1 : 0;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment reservation = arena.allocate(JAVA_LONG);
            check(
                    (MemorySegment)
                            RESERVE.invokeExact(
                                    (SegmentAllocator) arena,
                                    engine,
                                    granule,
                                    count,
                                    kind,
                                    reservation));
            return reservation.get(JAVA_LONG, 0);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts to put memory behind granules. */
    public long commit(long memory, int first, int count, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        COMMIT.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                memory,
                                first,
                                count,
                                tag,
                                operation));
    }

    /** Starts to take the memory of granules away. */
    public long decommit(long memory, int first, int count, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        DECOMMIT.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                memory,
                                first,
                                count,
                                tag,
                                operation));
    }

    /** Starts to map a file into granules. */
    public long map(long memory, int first, int count, long file, long offset, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        MAP.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                memory,
                                first,
                                count,
                                file,
                                offset,
                                tag,
                                operation));
    }

    /** Starts to take a file out of granules. */
    public long unmap(long memory, int first, int count, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        UNMAP.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                memory,
                                first,
                                count,
                                tag,
                                operation));
    }

    /** Starts to tell how a granule will be used. */
    public long adviseMemory(long memory, int granule, int advice, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        ADVISE_MEMORY.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                memory,
                                granule,
                                advice,
                                tag,
                                operation));
    }

    /** Starts to write a copy of the data to a granule. */
    public long writeMemory(long memory, int granule, byte[] data, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        WRITE_MEMORY.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                memory,
                                granule,
                                arena.allocateFrom(JAVA_BYTE, data),
                                (long) data.length,
                                tag,
                                operation));
    }

    /** Starts to copy the start of a granule. */
    public long readMemory(long memory, int granule, long size, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        READ_MEMORY.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                memory,
                                granule,
                                size,
                                tag,
                                operation));
    }

    /** Starts to read from a file into a granule. */
    public long readToMemory(long file, long offset, long memory, int granule, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        READ_TO_MEMORY.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                memory,
                                granule,
                                tag,
                                operation));
    }

    /** Starts to write the start of a granule to a file. */
    public long writeFromMemory(
            long file, long offset, long memory, int granule, long size, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        WRITE_FROM_MEMORY.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                memory,
                                granule,
                                size,
                                tag,
                                operation));
    }

    /** A word of the library, which is freed once nothing refers to it. */
    public static final class Word {
        private static final Cleaner CLEANER = Cleaner.create();

        private final MemorySegment word;

        /** Creates a word. */
        public Word(int value) throws Refused {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment place = arena.allocate(ADDRESS);
                check((MemorySegment) WORD_NEW.invokeExact((SegmentAllocator) arena, value, place));
                word = place.get(ADDRESS, 0);
            } catch (Refused refused) {
                throw refused;
            } catch (Throwable error) {
                throw unexpected(error);
            }
            MemorySegment made = word;
            Cleaner.Cleanable _ = CLEANER.register(this, () -> free(made));
        }

        private static void free(MemorySegment word) {
            try (Arena arena = Arena.ofConfined()) {
                WORD_FREE.invokeExact(arena.allocateFrom(ADDRESS, word));
            } catch (Throwable error) {
                throw unexpected(error);
            }
        }

        /** The value. */
        public int load() throws Refused {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment value = arena.allocate(JAVA_INT);
                check((MemorySegment) WORD_LOAD.invokeExact((SegmentAllocator) arena, word, value));
                return value.get(JAVA_INT, 0);
            } catch (Refused refused) {
                throw refused;
            } catch (Throwable error) {
                throw unexpected(error);
            } finally {
                Reference.reachabilityFence(this);
            }
        }

        /** Changes the value. */
        public void store(int value) throws Refused {
            try (Arena arena = Arena.ofConfined()) {
                check(
                        (MemorySegment)
                                WORD_STORE.invokeExact((SegmentAllocator) arena, word, value));
            } catch (Refused refused) {
                throw refused;
            } catch (Throwable error) {
                throw unexpected(error);
            } finally {
                Reference.reachabilityFence(this);
            }
        }

        /** Adds, and gives what the value was before. */
        public int add(int number) throws Refused {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment before = arena.allocate(JAVA_INT);
                check(
                        (MemorySegment)
                                WORD_ADD.invokeExact(
                                        (SegmentAllocator) arena, word, number, before));
                return before.get(JAVA_INT, 0);
            } catch (Refused refused) {
                throw refused;
            } catch (Throwable error) {
                throw unexpected(error);
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    /** Starts to wait for a wake of a word. */
    public long waitWord(Word word, int expected, long tag) throws Refused {
        try {
            return start((arena, operation) ->
                    (MemorySegment)
                            WORD_WAIT.invokeExact(
                                    (SegmentAllocator) arena,
                                    engine,
                                    word.word,
                                    expected,
                                    tag,
                                    operation));
        } finally {
            Reference.reachabilityFence(word);
        }
    }

    /** Starts to wake waits for a word. */
    public long wakeWord(Word word, int most, long tag) throws Refused {
        try {
            return start((arena, operation) ->
                    (MemorySegment)
                            WORD_WAKE.invokeExact(
                                    (SegmentAllocator) arena,
                                    engine,
                                    word.word,
                                    most,
                                    tag,
                                    operation));
        } finally {
            Reference.reachabilityFence(word);
        }
    }

    /** Creates a server end of a named pipe and returns its number. */
    public long pipeServer(String name, int flags) throws Refused {
        return open(PIPE_SERVER, name, flags);
    }

    /** A function for a device that takes at most one number. */
    public enum Device {
        WATCH("charon_watch", JAVA_LONG, JAVA_INT),
        FENCE_WAIT("charon_fence_wait", JAVA_LONG),
        SERIAL_DISCARD("charon_serial_discard", JAVA_LONG, JAVA_INT),
        SERIAL_EXCLUSIVE("charon_serial_exclusive", JAVA_LONG, JAVA_INT),
        SERIAL_DRAIN("charon_serial_drain", JAVA_LONG),
        SERIAL_WAIT("charon_serial_wait", JAVA_LONG, JAVA_INT),
        I2C_FUNCTIONS("charon_i2c_functions", JAVA_LONG),
        PIPE_CONNECT("charon_pipe_connect", JAVA_LONG),
        PIPE_DISCONNECT("charon_pipe_disconnect", JAVA_LONG);

        private final MethodHandle handle;

        Device(String name, ValueLayout... arguments) {
            handle = start(name, arguments);
        }
    }

    /** Starts an operation on a device. */
    public long device(Device function, long file, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        function.handle.invokeExact(
                                (SegmentAllocator) arena, engine, file, tag, operation));
    }

    /** Starts an operation on a device with a number. */
    public long device(Device function, long file, int number, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        function.handle.invokeExact(
                                (SegmentAllocator) arena, engine, file, number, tag, operation));
    }

    /** Starts to set up a serial line with the members of {@code charon_serial}. */
    public long configureSerial(long file, int[] settings, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment raw = arena.allocateFrom(JAVA_INT, settings);
            return (MemorySegment)
                    SERIAL_CONFIGURE.invokeExact(
                            (SegmentAllocator) arena, engine, file, raw, tag, operation);
        });
    }

    /** Starts a command that charon knows, without a number if {@code value} is null. */
    public long fcntl(long file, int command, @Nullable Integer value, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment number =
                    value == null ? MemorySegment.NULL : arena.allocateFrom(JAVA_INT, value);
            return (MemorySegment)
                    FCNTL.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            file,
                            command,
                            number,
                            tag,
                            operation);
        });
    }

    /** Starts any command. The library copies the memory. */
    public long unsafeFcntl(
            long file, int command, int argument, int value, byte[] memory, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        UNSAFE_FCNTL.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                command,
                                argument,
                                value,
                                arena.allocateFrom(JAVA_BYTE, memory),
                                (long) memory.length,
                                tag,
                                operation));
    }

    /** Starts a request. The library copies the memory. */
    public long unsafeIoctl(
            long file, long request, int argument, int value, byte[] memory, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        UNSAFE_IOCTL.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                request,
                                argument,
                                value,
                                arena.allocateFrom(JAVA_BYTE, memory),
                                (long) memory.length,
                                tag,
                                operation));
    }

    /** Starts a command to a driver. The library copies the payload and the data. */
    public long unsafeUringCommand(long file, int command, byte[] payload, byte[] data, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        UNSAFE_URING_COMMAND.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                command,
                                arena.allocateFrom(JAVA_BYTE, payload),
                                (long) payload.length,
                                arena.allocateFrom(JAVA_BYTE, data),
                                (long) data.length,
                                tag,
                                operation));
    }

    /** Starts to select a device of an I2C adapter. */
    public long selectI2c(long file, byte address, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        I2C_SELECT.invokeExact(
                                (SegmentAllocator) arena, engine, file, address, tag, operation));
    }

    /** Starts a transfer with the selected device. */
    public long transferSmbus(long file, int transfer, byte command, short value, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        I2C_TRANSFER.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                transfer,
                                command,
                                value,
                                tag,
                                operation));
    }

    /** A function of the library that computes. */
    public enum Function {
        ENCRYPT("charon_encrypt"),
        DECRYPT("charon_decrypt"),
        HASH("charon_hash"),
        MAC("charon_mac"),
        DERIVE_KEY("charon_derive_key"),
        SIGN("charon_sign"),
        VERIFY("charon_verify"),
        EXCHANGE_KEY("charon_exchange_key"),
        SEAL("charon_seal"),
        UNSEAL("charon_unseal"),
        COMPRESS("charon_compress"),
        DECOMPRESS("charon_decompress"),
        CHECKSUM("charon_checksum");

        private final MethodHandle handle;

        Function(String name) {
            handle = start(name, ADDRESS);
        }
    }

    /** What to compute with. A part that is not set is empty. */
    public static final class Input {
        private static final byte[] NOTHING = {};

        private final int algorithm;
        private boolean der;
        private long number;
        private final byte[][] parts = {NOTHING, NOTHING, NOTHING, NOTHING, NOTHING, NOTHING};

        /** Without any part. */
        public Input(int algorithm) {
            this.algorithm = algorithm;
        }

        /** Whether the key is a DER record. */
        public Input der(boolean record) {
            der = record;
            return this;
        }

        /** A length, a seed, a level or a limit. */
        public Input number(long value) {
            number = value;
            return this;
        }

        /** The input. */
        public Input data(byte[] bytes) {
            return part(0, bytes);
        }

        /** The key. */
        public Input key(byte[] bytes) {
            return part(1, bytes);
        }

        /** The nonce or the salt. */
        public Input nonce(byte[] bytes) {
            return part(2, bytes);
        }

        /** What is only protected. */
        public Input associated(byte[] bytes) {
            return part(3, bytes);
        }

        /** What the result is for. */
        public Input info(byte[] bytes) {
            return part(4, bytes);
        }

        /** The signature to verify. */
        public Input signature(byte[] bytes) {
            return part(5, bytes);
        }

        private Input part(int index, byte[] bytes) {
            parts[index] = bytes;
            return this;
        }
    }

    /**
     * Starts a computation. The library copies the input before this returns, and the copies that
     * this makes for it are wiped.
     */
    public long compute(Function function, Input input, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment raw = arena.allocate(INPUT);
            raw.set(JAVA_INT, 0, input.algorithm);
            raw.set(JAVA_INT, 4, input.der ? 1 : 0);
            raw.set(JAVA_LONG, 8, input.number);
            MemorySegment[] copies = new MemorySegment[input.parts.length];
            for (int index = 0; index < copies.length; index++) {
                copies[index] = arena.allocateFrom(JAVA_BYTE, input.parts[index]);
                raw.set(ADDRESS, 16 + index * 16L, copies[index]);
                raw.set(JAVA_LONG, 24 + index * 16L, input.parts[index].length);
            }
            try {
                return (MemorySegment)
                        function.handle.invokeExact(
                                (SegmentAllocator) arena, engine, raw, tag, operation);
            } finally {
                for (MemorySegment copy : copies) {
                    var _ = copy.fill((byte) 0);
                }
            }
        });
    }

    /** Sends a signal to a child, or forgets the child for 0. */
    public void signalChild(long child, int signal) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            SegmentAllocator room = arena;
            check(
                    signal == 0
                            ? (MemorySegment) CHILD_RELEASE.invokeExact(room, engine, child)
                            : (MemorySegment)
                                    CHILD_SIGNAL.invokeExact(room, engine, child, signal));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    private interface Start {
        MemorySegment on(Arena arena, MemorySegment operation) throws Throwable;
    }

    /** Starts an operation and returns its number. */
    private static long start(Start call) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment operation = arena.allocate(JAVA_LONG);
            check(call.on(arena, operation));
            return operation.get(JAVA_LONG, 0);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /**
     * A path.
     *
     * @param directory the number of the open directory where it starts, or 0
     * @param path the path
     */
    public record At(long directory, String path) {}

    /** Starts to read. */
    public long read(long file, long offset, int size, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        READ.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                (long) size,
                                tag,
                                operation));
    }

    /** Starts to write a copy of the data. */
    public long write(long file, long offset, byte[] data, long tag) throws Refused {
        return start((arena, operation) ->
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
    }

    /** Starts to read into parts of these sizes. */
    public long readVectored(long file, long offset, int[] sizes, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        READ_VECTORED.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                arena.allocateFrom(
                                        JAVA_LONG, Arrays.stream(sizes).asLongStream().toArray()),
                                (long) sizes.length,
                                tag,
                                operation));
    }

    /** Starts to write a copy of the parts. */
    public long writeVectored(long file, long offset, List<byte[]> parts, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment list = arena.allocate(PART, parts.size());
            for (int index = 0; index < parts.size(); index++) {
                byte[] part = parts.get(index);
                MemorySegment record = list.asSlice(index * PART.byteSize(), PART);
                record.set(ADDRESS, 0, arena.allocateFrom(JAVA_BYTE, part));
                record.set(JAVA_LONG, ADDRESS.byteSize(), part.length);
            }
            return (MemorySegment)
                    WRITE_VECTORED.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            file,
                            offset,
                            list,
                            (long) parts.size(),
                            tag,
                            operation);
        });
    }

    /** Starts to copy between two files. */
    public long copyRange(long from, long fromOffset, long to, long toOffset, int length, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        COPY_RANGE.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                from,
                                fromOffset,
                                to,
                                toOffset,
                                length,
                                tag,
                                operation));
    }

    /** Starts to move bytes to or from a pipe. */
    public long splice(long from, long fromOffset, long to, long toOffset, int length, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        SPLICE.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                from,
                                fromOffset,
                                to,
                                toOffset,
                                length,
                                tag,
                                operation));
    }

    /** Starts to move bytes between two files, by the way that they allow. */
    public long transfer(long from, long fromOffset, long to, long toOffset, int length, long tag)
            throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        TRANSFER.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                from,
                                fromOffset,
                                to,
                                toOffset,
                                length,
                                tag,
                                operation));
    }

    /** Starts to copy from one pipe to another. */
    public long tee(long from, long to, int length, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        TEE.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                from,
                                to,
                                length,
                                tag,
                                operation));
    }

    /** Starts to create a pipe. */
    public long pipe(long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment) PIPE.invokeExact((SegmentAllocator) arena, engine, tag, operation));
    }

    /** Starts to look a host up. */
    public long resolve(String host, int port, int family, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment name = text(arena, host);
            return (MemorySegment)
                    RESOLVE.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            name,
                            name.byteSize(),
                            port,
                            family,
                            tag,
                            operation);
        });
    }

    /** Starts to send one datagram, without an address to the peer. */
    public long sendTo(long socket, byte[] data, @Nullable Address to, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, data);
            MemorySegment address = to == null ? MemorySegment.NULL : place(arena, to);
            return (MemorySegment)
                    SEND_TO.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            socket,
                            bytes,
                            (long) data.length,
                            address,
                            tag,
                            operation);
        });
    }

    /** As {@link #sendTo}, without the copy of the kernel. */
    public long sendToZeroCopy(long socket, byte[] data, @Nullable Address to, long tag)
            throws Refused {
        return start((arena, operation) -> {
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, data);
            MemorySegment address = to == null ? MemorySegment.NULL : place(arena, to);
            return (MemorySegment)
                    SEND_TO_ZERO_COPY.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            socket,
                            bytes,
                            (long) data.length,
                            address,
                            tag,
                            operation);
        });
    }

    /** As {@link #sendTo}, with details. */
    public long sendMessage(
            long socket,
            byte[] data,
            @Nullable Address to,
            @Nullable Address source,
            int networkInterface,
            int segmentSize,
            long transmitTime,
            boolean zeroCopy,
            long tag)
            throws Refused {
        return start((arena, operation) -> {
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, data);
            MemorySegment address = to == null ? MemorySegment.NULL : place(arena, to);
            MemorySegment details = arena.allocate(SEND_DETAILS);
            details.set(JAVA_LONG, 0, transmitTime);
            details.set(JAVA_INT, 8, zeroCopy ? 1 : 0);
            details.set(JAVA_INT, 12, segmentSize);
            details.set(JAVA_INT, 16, networkInterface);
            if (source != null) {
                var _ = details.asSlice(20, ADDRESS_RECORD).copyFrom(place(arena, source));
            }
            return (MemorySegment)
                    SEND_MESSAGE.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            socket,
                            bytes,
                            (long) data.length,
                            address,
                            details,
                            tag,
                            operation);
        });
    }

    /** Starts to wait for the time at which a datagram was sent. */
    public long receiveTransmitReport(long socket, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        RECEIVE_TRANSMIT_REPORT.invokeExact(
                                (SegmentAllocator) arena, engine, socket, tag, operation));
    }

    /** Starts to receive one datagram. */
    public long receiveFrom(long socket, long size, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        RECEIVE_FROM.invokeExact(
                                (SegmentAllocator) arena, engine, socket, size, tag, operation));
    }

    /** Starts to send copies of open files and a byte. */
    public long sendFiles(long socket, byte marker, long[] files, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment numbers = arena.allocateFrom(JAVA_LONG, files);
            return (MemorySegment)
                    SEND_FILES.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            socket,
                            marker,
                            numbers,
                            (long) files.length,
                            tag,
                            operation);
        });
    }

    /** Starts to receive one byte and the files that were sent with it. */
    public long receiveFiles(long socket, long most, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        RECEIVE_FILES.invokeExact(
                                (SegmentAllocator) arena, engine, socket, most, tag, operation));
    }

    /** Starts to set an option of a stream socket to a name. */
    public long setOptionName(long socket, int option, String value, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment name = text(arena, value);
            return (MemorySegment)
                    SET_OPTION_NAME.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            socket,
                            option,
                            name,
                            name.byteSize(),
                            tag,
                            operation);
        });
    }

    /** Starts to set an option of a stream socket. */
    public long setOption(long socket, int option, long value, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        SET_OPTION.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                socket,
                                option,
                                value,
                                tag,
                                operation));
    }

    /** What divides offsets, what divides lengths, and the limit of direct I/O, or zeros. */
    public long[] directAlignment(long file) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment found = arena.allocate(JAVA_LONG, 3);
            check(
                    (MemorySegment)
                            DIRECT_ALIGNMENT.invokeExact(
                                    (SegmentAllocator) arena, engine, file, found));
            return found.toArray(JAVA_LONG);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts to create a socket. */
    public long socket(int family, int kind, int options, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        SOCKET.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                family,
                                kind,
                                options,
                                tag,
                                operation));
    }

    /** An option of a new socket, with the bytes of its name if it has one. */
    @SuppressWarnings("ArrayRecordComponent")
    public record SocketOption(int option, long value, byte @Nullable [] name) {}

    /** Starts to create a socket with options, which are copied before this returns. */
    public long socket(int family, int kind, int flags, List<SocketOption> options, long tag)
            throws Refused {
        return start((arena, operation) -> {
            MemorySegment list = arena.allocate(SOCKET_OPTION, options.size());
            for (int index = 0; index < options.size(); index++) {
                SocketOption option = options.get(index);
                MemorySegment record =
                        list.asSlice(index * SOCKET_OPTION.byteSize(), SOCKET_OPTION);
                record.set(JAVA_INT, 0, option.option());
                record.set(JAVA_LONG, 8, option.value());
                byte[] name = option.name();
                if (name != null) {
                    // One byte more, because an empty name needs an address too.
                    MemorySegment bytes = arena.allocate(name.length + 1L);
                    MemorySegment.copy(name, 0, bytes, JAVA_BYTE, 0, name.length);
                    record.set(ADDRESS, 16, bytes);
                    record.set(JAVA_LONG, 24, name.length);
                }
            }
            return (MemorySegment)
                    SOCKET_WITH_OPTIONS.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            family,
                            kind,
                            flags,
                            list,
                            (long) options.size(),
                            tag,
                            operation);
        });
    }

    /** Starts to give a socket its address. */
    public long bind(long socket, Address to, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment address = place(arena, to);
            return (MemorySegment)
                    BIND.invokeExact(
                            (SegmentAllocator) arena, engine, socket, address, tag, operation);
        });
    }

    /** Starts to let a socket take connections. */
    public long listen(long socket, int backlog, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        LISTEN.invokeExact(
                                (SegmentAllocator) arena, engine, socket, backlog, tag, operation));
    }

    /** Starts to take a connection. */
    public long accept(long socket, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        ACCEPT.invokeExact(
                                (SegmentAllocator) arena, engine, socket, tag, operation));
    }

    /** Starts to take connections. */
    public long acceptStream(long socket, int credit, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        ACCEPT_STREAM.invokeExact(
                                (SegmentAllocator) arena, engine, socket, credit, tag, operation));
    }

    /** Starts to receive until the peer ends. */
    public long receiveStream(long socket, int credit, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        RECEIVE_STREAM.invokeExact(
                                (SegmentAllocator) arena, engine, socket, credit, tag, operation));
    }

    /** Starts to read a pipe or a device until its end. */
    public long readStream(long file, int credit, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        READ_STREAM.invokeExact(
                                (SegmentAllocator) arena, engine, file, credit, tag, operation));
    }

    /** Lets a stream give more items. */
    public void streamCredit(long operation, int items) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            check(
                    (MemorySegment)
                            STREAM_CREDIT.invokeExact(
                                    (SegmentAllocator) arena, engine, operation, items));
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts to connect a socket. */
    public long connect(long socket, Address to, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment address = place(arena, to);
            return (MemorySegment)
                    CONNECT.invokeExact(
                            (SegmentAllocator) arena, engine, socket, address, tag, operation);
        });
    }

    /** Starts to receive. */
    public long receive(long socket, long size, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        RECEIVE.invokeExact(
                                (SegmentAllocator) arena, engine, socket, size, tag, operation));
    }

    /** Starts to send a copy of the data. */
    public long send(long socket, byte[] data, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, data);
            return (MemorySegment)
                    SEND.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            socket,
                            bytes,
                            (long) data.length,
                            tag,
                            operation);
        });
    }

    /** As {@link #send}, without the copy of the kernel. */
    public long sendZeroCopy(long socket, byte[] data, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, data);
            return (MemorySegment)
                    SEND_ZERO_COPY.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            socket,
                            bytes,
                            (long) data.length,
                            tag,
                            operation);
        });
    }

    /** Starts to end one or both directions of a connection. */
    public long shutdown(long socket, int how, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        SHUTDOWN_SOCKET.invokeExact(
                                (SegmentAllocator) arena, engine, socket, how, tag, operation));
    }

    /** Starts to wait until a file is ready. */
    public long poll(long file, int interest, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        POLL.invokeExact(
                                (SegmentAllocator) arena, engine, file, interest, tag, operation));
    }

    /**
     * The address of a socket.
     *
     * @param family what kind of address it is
     * @param port the port
     * @param number the scope of an IPv6 address, or the context identifier of a virtual machine
     * @param bytes an IP address, a path or a name
     */
    @SuppressWarnings("ArrayRecordComponent") // It only carries the bytes to the public class.
    public record Address(int family, int port, int number, byte[] bytes) {}

    /** The record {@code charon_datagram}. The bits of {@code known} tell what is there. */
    public record Details(
            long timestamp,
            int known,
            int hopLimit,
            int trafficClass,
            int segmentSize,
            int networkInterface,
            int transmitId,
            int transmitStage,
            Address destination) {}

    private static MemorySegment place(Arena arena, Address address) throws Refused {
        byte[] bytes = address.bytes();
        if (bytes.length > MAX_NAME) {
            throw new Refused(KIND_INVALID_INPUT, 0);
        }
        MemorySegment raw = arena.allocate(ADDRESS_RECORD);
        raw.setAtIndex(JAVA_INT, 0, address.family());
        raw.setAtIndex(JAVA_INT, 1, address.port());
        raw.setAtIndex(JAVA_INT, 2, address.number());
        raw.setAtIndex(JAVA_INT, 4, bytes.length);
        MemorySegment.copy(bytes, 0, raw, JAVA_BYTE, ADDRESS_BYTES, bytes.length);
        return raw;
    }

    private static Address taken(MemorySegment raw) {
        int family = raw.getAtIndex(JAVA_INT, 0);
        int length =
                switch (family) {
                    case 1 -> 4;
                    case 2 -> 16;
                    default -> raw.getAtIndex(JAVA_INT, 4);
                };
        return new Address(
                family,
                raw.getAtIndex(JAVA_INT, 1),
                raw.getAtIndex(JAVA_INT, 2),
                raw.asSlice(ADDRESS_BYTES, length).toArray(JAVA_BYTE));
    }

    /** The address of a socket or of its peer. */
    public Address address(long socket, boolean peer) throws Refused {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment raw = arena.allocate(ADDRESS_RECORD);
            check(
                    (MemorySegment)
                            SOCKET_ADDRESS.invokeExact(
                                    (SegmentAllocator) arena, engine, socket, peer ? 1 : 0, raw));
            return taken(raw);
        } catch (Refused refused) {
            throw refused;
        } catch (Throwable error) {
            throw unexpected(error);
        }
    }

    /** Starts a timer. */
    public long sleep(long nanoseconds, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        SLEEP.invokeExact(
                                (SegmentAllocator) arena, engine, nanoseconds, tag, operation));
    }

    /** Starts to open a file. */
    public long openAt(At at, int flags, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment path = text(arena, at.path());
            return (MemorySegment)
                    OPEN_AT.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            at.directory(),
                            path,
                            path.byteSize(),
                            flags,
                            tag,
                            operation);
        });
    }

    /** Starts to close a file. */
    public long closeAsync(long file, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        CLOSE_ASYNC.invokeExact(
                                (SegmentAllocator) arena, engine, file, tag, operation));
    }

    /** Starts to read metadata. */
    public long stat(At at, int flags, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment path = text(arena, at.path());
            return (MemorySegment)
                    STAT.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            at.directory(),
                            path,
                            path.byteSize(),
                            flags,
                            tag,
                            operation);
        });
    }

    /** Starts to write a file to storage. */
    public long sync(long file, int dataOnly, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        SYNC.invokeExact(
                                (SegmentAllocator) arena, engine, file, dataOnly, tag, operation));
    }

    /** Starts to write a range to storage. */
    public long syncRange(long file, long offset, long length, int steps, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        SYNC_RANGE.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                length,
                                steps,
                                tag,
                                operation));
    }

    /** Starts to change the space of a range. */
    public long allocate(long file, long offset, long length, int mode, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        ALLOCATE.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                length,
                                mode,
                                tag,
                                operation));
    }

    /** Starts to set the length. */
    public long truncate(long file, long length, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        TRUNCATE.invokeExact(
                                (SegmentAllocator) arena, engine, file, length, tag, operation));
    }

    /** Starts to tell how a range will be used. */
    public long advise(long file, long offset, long length, int advice, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        ADVISE.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                length,
                                advice,
                                tag,
                                operation));
    }

    /** Starts to create a directory. */
    public long createDirectory(At at, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment path = text(arena, at.path());
            return (MemorySegment)
                    CREATE_DIRECTORY.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            at.directory(),
                            path,
                            path.byteSize(),
                            tag,
                            operation);
        });
    }

    /** Starts to remove a file. */
    public long removeFile(At at, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment path = text(arena, at.path());
            return (MemorySegment)
                    REMOVE_FILE.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            at.directory(),
                            path,
                            path.byteSize(),
                            tag,
                            operation);
        });
    }

    /** Starts to remove a directory. */
    public long removeDirectory(At at, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment path = text(arena, at.path());
            return (MemorySegment)
                    REMOVE_DIRECTORY.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            at.directory(),
                            path,
                            path.byteSize(),
                            tag,
                            operation);
        });
    }

    /** Starts to rename a file. */
    public long rename(At old, At made, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment from = text(arena, old.path());
            MemorySegment to = text(arena, made.path());
            return (MemorySegment)
                    RENAME.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            old.directory(),
                            from,
                            from.byteSize(),
                            made.directory(),
                            to,
                            to.byteSize(),
                            tag,
                            operation);
        });
    }

    /** Starts to create a symbolic link. */
    public long symlink(String target, At at, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment says = text(arena, target);
            MemorySegment path = text(arena, at.path());
            return (MemorySegment)
                    SYMLINK.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            says,
                            says.byteSize(),
                            at.directory(),
                            path,
                            path.byteSize(),
                            tag,
                            operation);
        });
    }

    /** Starts to give a file another name. */
    public long link(At old, At made, int flags, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment from = text(arena, old.path());
            MemorySegment to = text(arena, made.path());
            return (MemorySegment)
                    LINK.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            old.directory(),
                            from,
                            from.byteSize(),
                            made.directory(),
                            to,
                            to.byteSize(),
                            flags,
                            tag,
                            operation);
        });
    }

    /** Starts to read an attribute of the open file, or of the path if that is 0. */
    public long getAttribute(At owner, String name, int size, long tag) throws Refused {
        return start((arena, operation) -> {
            MemorySegment path = text(arena, owner.path());
            MemorySegment key = text(arena, name);
            return (MemorySegment)
                    GET_ATTRIBUTE.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            owner.directory(),
                            path,
                            path.byteSize(),
                            key,
                            key.byteSize(),
                            (long) size,
                            tag,
                            operation);
        });
    }

    /** Starts to write an attribute of the open file, or of the path if that is 0. */
    public long setAttribute(At owner, String name, byte[] value, int mode, long tag)
            throws Refused {
        return start((arena, operation) -> {
            MemorySegment path = text(arena, owner.path());
            MemorySegment key = text(arena, name);
            return (MemorySegment)
                    SET_ATTRIBUTE.invokeExact(
                            (SegmentAllocator) arena,
                            engine,
                            owner.directory(),
                            path,
                            path.byteSize(),
                            key,
                            key.byteSize(),
                            arena.allocateFrom(JAVA_BYTE, value),
                            (long) value.length,
                            mode,
                            tag,
                            operation);
        });
    }

    /** Starts to lock a range. */
    public long lock(long file, long offset, long length, int flags, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        LOCK.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                length,
                                flags,
                                tag,
                                operation));
    }

    /** Starts to release a lock. */
    public long unlock(long file, long offset, long length, long tag) throws Refused {
        return start((arena, operation) ->
                (MemorySegment)
                        UNLOCK.invokeExact(
                                (SegmentAllocator) arena,
                                engine,
                                file,
                                offset,
                                length,
                                tag,
                                operation));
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
