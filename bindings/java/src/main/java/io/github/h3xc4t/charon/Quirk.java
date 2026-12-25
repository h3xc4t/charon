package io.github.h3xc4t.charon;

import java.util.Set;

/** What an engine may do that it refuses by default. docs/quirks.md of charon explains each. */
public enum Quirk {
    /**
     * Linux: closing the engine waits at most the release grace for zero-copy sends, then leaks
     * their buffers.
     */
    LEAK_UNRELEASED_ZERO_COPY(1 << 0),
    /**
     * macOS: a wait for a signal can hold the thread of the engine if other code takes the signal.
     */
    SIGNAL_WAIT_MAY_BLOCK(1 << 1),
    /** Windows: a wait for the end of the console only reports it. The process still ends. */
    CONSOLE_END_NOTIFY_ONLY(1 << 2),
    /** Windows: a wait for Ctrl-C may never end if the console or a parent has disabled it. */
    CONSOLE_INTERRUPT_MAY_NEVER_COME(1 << 3),
    /** A name lookup can hold a worker without a limit. */
    DNS_MAY_BLOCK(1 << 4),
    /** A commit of memory may succeed although there is no memory behind it. */
    LAZY_COMMIT(1 << 5),
    /** A failed map or unmap of a file can lose a part of the reservation. */
    MAP_MAY_LOSE_GRANULES(1 << 6),
    /**
     * FreeBSD: allow opens that create or truncate. One can do so and then fail at the limit of
     * open files.
     */
    OPEN_MAY_MODIFY_AT_FD_LIMIT(1 << 7),
    /**
     * FreeBSD: allow reserving space for a file. That can take space and then fail at the size
     * limit.
     */
    RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT(1 << 8),
    /** A raw control can hold a worker without a limit. */
    RAW_CONTROL_MAY_BLOCK(1 << 9),
    /** A connect to a Unix socket may look up its path on the thread of the engine. */
    UNIX_PATH_CONNECT_MAY_BLOCK(1 << 10),
    /** A process started at the wrong time can inherit received descriptors. */
    RECV_HANDLES_LATE_CLOEXEC(1 << 11),
    /** Windows: a failed transfer of a socket can leave a copy in the receiver until that ends. */
    WINDOWS_SOCKET_TRANSFER_MAY_LEAK(1 << 12),
    /**
     * BSD, macOS, illumos and Redox: a failed decommit of memory can lose a part of the
     * reservation.
     */
    DECOMMIT_MAY_LOSE_GRANULES(1 << 13),
    /** Linux: take the largest ring of the system if more entries are asked for. */
    CLAMP_RING_ENTRIES(1 << 14),
    /** Copy the data of a zero-copy send where the system cannot do without. */
    COPY_ZERO_COPY_SEND(1 << 15),
    /** Linux: copy through memory between file systems that cannot copy themselves. */
    COPY_ACROSS_FILESYSTEMS(1 << 16),
    /** Operations that wait for others may hold a worker without a limit. */
    POOL_MAY_WAIT(1 << 17),
    /** Advice about memory may also reach what shares its first and last page. */
    MEM_ADVISE_ROUNDS_OUT(1 << 18),
    /** Windows: discarded memory may keep its old bytes instead of reading as zeros. */
    WINDOWS_DISCARD_MAY_KEEP_BYTES(1 << 19),
    /** Windows: populating memory is only a hint. */
    WINDOWS_POPULATE_MAY_FAULT_LATER(1 << 20),
    /** illumos and Solaris: allow watching files, which reports no truncation. */
    WATCH_MISSES_TRUNCATION(1 << 21),
    /**
     * Windows: allow the backend that also runs procedure calls queued to the thread of the engine.
     */
    ALERTABLE_WAITS(1 << 22),
    /**
     * Allow offload. A function can hold a worker for ever, and freeing the engine waits for it.
     */
    OFFLOAD_MAY_BLOCK(1 << 23);

    private final int number;

    Quirk(int number) {
        this.number = number;
    }

    static int number(Set<Quirk> all) {
        int number = 0;
        for (Quirk one : all) {
            number |= one.number;
        }
        return number;
    }
}
