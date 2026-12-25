package io.github.h3xc4t.charon;

import java.util.Set;

/** What an engine may use of what the system has. */
public enum Backend {
    /** What never blocks runs at once on the thread of the engine. */
    INLINE(1 << 0),
    /** Linux io_uring. */
    LINUX_IO_URING(1 << 1),
    /** Linux epoll. */
    LINUX_EPOLL(1 << 2),
    /** Linux native AIO. */
    LINUX_LIBAIO(1 << 3),
    /** Windows IoRing. */
    WIN_IORING(1 << 4),
    /** Windows registered I/O. */
    WIN_RIO(1 << 5),
    /** Windows I/O completion ports. */
    WIN_IOCP(1 << 6),
    /** Windows alertable I/O. Needs the quirk ALERTABLE_WAITS. */
    WIN_APC(1 << 7),
    /** macOS kqueue. */
    DARWIN_KQUEUE(1 << 8),
    /** macOS kernel AIO. */
    DARWIN_POSIX_AIO(1 << 9),
    /** BSD kqueue. */
    BSD_KQUEUE(1 << 10),
    /** FreeBSD kernel AIO. */
    BSD_KERNEL_AIO(1 << 11),
    /** illumos and Solaris event ports. */
    SOLARIS_EVENT_PORTS(1 << 12),
    /** illumos and Solaris /dev/poll. */
    SOLARIS_DEVPOLL(1 << 13),
    /** Redox events. */
    REDOX_EVENT(1 << 14),
    /** poll and ppoll. */
    POSIX_POLL(1 << 15),
    /** Parallel work on the processors, in builds that have it. */
    CPU_BOUND(1 << 16),
    /** Threads for calls that block. */
    BLOCKING_POOL(1 << 17);

    private final int number;

    Backend(int number) {
        this.number = number;
    }

    static int number(Set<Backend> all) {
        int number = 0;
        for (Backend one : all) {
            number |= one.number;
        }
        return number;
    }
}
