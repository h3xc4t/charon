using Charon.Interop;

namespace Charon;

/// <summary>What an operation did although it did not complete.</summary>
public enum Effect
{
    /// <summary>It changed nothing.</summary>
    None = 0,

    /// <summary>Some bytes moved first.</summary>
    Partial = 1,

    /// <summary>Some bytes moved first, and others are gone.</summary>
    PartialLoss = 2,

    /// <summary>It took full effect although it was canceled.</summary>
    Committed = 3,

    /// <summary>What it did is unknown.</summary>
    Uncertain = 4,
}

/// <summary>A failure, with what the operation did before it.</summary>
public sealed class CharonException : IOException
{
    /// <summary>Creates a failure of the kind <see cref="ErrorKind.Other"/>.</summary>
    public CharonException()
        : this(ErrorKind.Other)
    {
    }

    /// <summary>Creates a failure of the kind <see cref="ErrorKind.Other"/>.</summary>
    public CharonException(string message)
        : base(message) => Kind = ErrorKind.Other;

    /// <summary>Creates a failure of the kind <see cref="ErrorKind.Other"/>.</summary>
    public CharonException(string message, Exception innerException)
        : base(message, innerException) => Kind = ErrorKind.Other;

    internal CharonException(ErrorKind kind, int osCode = 0)
        : base(osCode == 0 ? $"{kind}" : $"{kind}, system code {osCode}")
    {
        Kind = kind;
        OSCode = osCode;
    }

    internal CharonException(in Completion completion)
        : this(
            completion.Outcome == Native.Canceled ? ErrorKind.Canceled : KindOf(completion.Error),
            completion.Error.OSCode)
    {
        Effect = completion.Effect <= (uint)Effect.Uncertain
            ? (Effect)completion.Effect
            : Effect.Uncertain;
        Transferred = completion.Transferred;
        Lost = completion.Lost;
    }

    /// <summary>What failed.</summary>
    public ErrorKind Kind { get; }

    /// <summary>The code of the system, or 0.</summary>
    public int OSCode { get; }

    /// <summary>What the operation did.</summary>
    public Effect Effect { get; }

    /// <summary>Bytes that moved before the failure.</summary>
    public long Transferred { get; }

    /// <summary>Bytes that are gone.</summary>
    public long Lost { get; }

    internal static void ThrowIfRefused(Status status)
    {
        if (status.Kind != 0)
        {
            throw new CharonException(KindOf(status), status.OSCode);
        }
    }

    /// <summary>A kind of a newer library is <see cref="ErrorKind.Other"/>.</summary>
    private static ErrorKind KindOf(Status status)
    {
        ErrorKind kind = (ErrorKind)status.Kind;
        return Enum.IsDefined(kind) ? kind : ErrorKind.Other;
    }
}
