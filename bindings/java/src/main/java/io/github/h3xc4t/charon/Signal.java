package io.github.h3xc4t.charon;

/** A signal for a {@link Child}. Windows, illumos and Solaris have only {@link #KILL}. */
public enum Signal {
    /** Ends a process at once. */
    KILL(1),
    /** SIGHUP. */
    HANGUP(2),
    /** SIGINT. */
    INTERRUPT(3),
    /** SIGQUIT. */
    QUIT(4),
    /** SIGTERM. */
    TERMINATE(5),
    /** SIGUSR1. */
    USER1(6),
    /** SIGUSR2. */
    USER2(7),
    /** SIGPIPE. */
    PIPE(8),
    /** SIGALRM. */
    ALARM(9),
    /** SIGVTALRM. */
    VIRTUAL_ALARM(10),
    /** SIGPROF. */
    PROFILE(11),
    /** SIGCHLD. */
    CHILD(12),
    /** SIGCONT. */
    CONTINUE(13),
    /** SIGTSTP. */
    TERMINAL_STOP(14),
    /** SIGTTIN. */
    TERMINAL_INPUT(15),
    /** SIGTTOU. */
    TERMINAL_OUTPUT(16),
    /** SIGWINCH. */
    WINDOW_CHANGE(17),
    /** SIGURG. */
    URGENT(18),
    /** SIGIO. */
    IO(19),
    /** SIGXCPU. */
    CPU_LIMIT(20);

    final int number;

    Signal(int number) {
        this.number = number;
    }
}
