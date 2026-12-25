namespace Charon;

/// <summary>
/// A signal for a <see cref="Child"/>. Windows, illumos and Solaris have only <see cref="Kill"/>.
/// </summary>
public enum Signal
{
    /// <summary>No signal, which is refused.</summary>
    None = 0,

    /// <summary>Ends a process at once.</summary>
    Kill = 1,

    /// <summary>SIGHUP.</summary>
    Hangup = 2,

    /// <summary>SIGINT.</summary>
    Interrupt = 3,

    /// <summary>SIGQUIT.</summary>
    Quit = 4,

    /// <summary>SIGTERM.</summary>
    Terminate = 5,

    /// <summary>SIGUSR1.</summary>
    User1 = 6,

    /// <summary>SIGUSR2.</summary>
    User2 = 7,

    /// <summary>SIGPIPE.</summary>
    Pipe = 8,

    /// <summary>SIGALRM.</summary>
    Alarm = 9,

    /// <summary>SIGVTALRM.</summary>
    VirtualAlarm = 10,

    /// <summary>SIGPROF.</summary>
    Profile = 11,

    /// <summary>SIGCHLD.</summary>
    Child = 12,

    /// <summary>SIGCONT.</summary>
    Continue = 13,

    /// <summary>SIGTSTP.</summary>
    TerminalStop = 14,

    /// <summary>SIGTTIN.</summary>
    TerminalInput = 15,

    /// <summary>SIGTTOU.</summary>
    TerminalOutput = 16,

    /// <summary>SIGWINCH.</summary>
    WindowChange = 17,

    /// <summary>SIGURG.</summary>
    Urgent = 18,

    /// <summary>SIGIO.</summary>
    IO = 19,

    /// <summary>SIGXCPU.</summary>
    CpuLimit = 20,
}
