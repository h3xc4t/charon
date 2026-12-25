using Charon.Interop;

namespace Charon;

/// <summary>The argument of a command. The default is none.</summary>
public readonly record struct RawArgument
{
    private readonly byte[]? _memory;

    private RawArgument(uint kind, int value, byte[]? memory)
    {
        Kind = kind;
        Value = value;
        _memory = memory;
    }

    internal uint Kind { get; }

    internal int Value { get; }

    internal ReadOnlySpan<byte> Memory => _memory;

    /// <summary>A number.</summary>
    /// <param name="value">The number.</param>
    /// <returns>The argument.</returns>
    public static RawArgument Number(int value) => new(1, value, null);

    /// <summary>The address of a copy of these bytes, which the command reads.</summary>
    /// <param name="memory">The bytes.</param>
    /// <returns>The argument.</returns>
    public static RawArgument Read(ReadOnlySpan<byte> memory) => new(2, 0, memory.ToArray());

    /// <summary>The address of zero bytes, which the command writes.</summary>
    /// <param name="size">How many.</param>
    /// <returns>The argument.</returns>
    public static RawArgument Write(int size) => new(3, 0, new byte[size]);

    /// <summary>The address of a copy of these bytes, which the command reads and writes.</summary>
    /// <param name="memory">The bytes.</param>
    /// <returns>The argument.</returns>
    public static RawArgument ReadWrite(ReadOnlySpan<byte> memory) => new(4, 0, memory.ToArray());
}

/// <summary>What a command gave.</summary>
/// <param name="Value">What it returned.</param>
/// <param name="Memory">Its memory afterwards, or nothing if it had none.</param>
public sealed record RawResult(int Value, ReadOnlyMemory<byte> Memory)
{
    internal static RawResult From(Engine.Ended ended) =>
        new(unchecked((int)ended.Transferred), ended.Data);
}

/// <content>Commands that the caller names by their numbers.</content>
public sealed partial class CharonFile
{
    /// <summary>
    /// Runs an <c>fcntl(2)</c> command that charon knows. One that may wait needs
    /// <see cref="Quirks.RawControlMayBlock"/>. Windows has none.
    /// </summary>
    /// <param name="command">Its number.</param>
    /// <param name="value">The number that it takes, or null for none.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>What it returned.</returns>
    public async Task<int> FcntlAsync(
        int command, int? value = null, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.Fcntl(
                engine, Number, command, value is { } number ? [number] : default, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return RawResult.From(ended).Value;
    }

    /// <summary>Runs any <c>fcntl(2)</c> command.</summary>
    /// <remarks>
    /// The caller vouches that the command uses only the memory of its argument, keeps no pointer,
    /// and changes nothing that the engine relies on: <c>O_NONBLOCK</c>, close-on-exec, duplicates
    /// of the descriptor, and signals to the process. One that charon does not know needs a library
    /// built with <c>charon_hazmat</c>, and <see cref="Quirks.RawControlMayBlock"/>.
    /// </remarks>
    /// <param name="command">Its number.</param>
    /// <param name="argument">Its argument.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>What it gave.</returns>
    public async Task<RawResult> UnsafeFcntlAsync(
        int command, RawArgument argument = default, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.UnsafeFcntl(
                engine, Number, command, argument.Kind, argument.Value, argument.Memory,
                (nuint)argument.Memory.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return RawResult.From(ended);
    }

    /// <summary>Runs an <c>ioctl(2)</c> request, or a control code of Windows.</summary>
    /// <remarks>
    /// The caller vouches for it as for <see cref="UnsafeFcntlAsync"/>. It needs a library built with
    /// <c>charon_hazmat</c>, and <see cref="Quirks.RawControlMayBlock"/>.
    /// </remarks>
    /// <param name="request">Its number.</param>
    /// <param name="argument">Its argument.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>What it gave.</returns>
    public async Task<RawResult> UnsafeIoctlAsync(
        ulong request, RawArgument argument = default, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.UnsafeIoctl(
                engine, Number, request, argument.Kind, argument.Value, argument.Memory,
                (nuint)argument.Memory.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return RawResult.From(ended);
    }

    /// <summary>Gives a command of io_uring to the driver of the file.</summary>
    /// <remarks>
    /// The caller vouches for it as for <see cref="UnsafeFcntlAsync"/>. It needs a library built with
    /// <c>charon_hazmat</c>.
    /// </remarks>
    /// <param name="command">Its number.</param>
    /// <param name="payload">Its 16 or 80 bytes.</param>
    /// <param name="data">What the driver gets a copy of.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>What it gave.</returns>
    public async Task<RawResult> UnsafeUringCommandAsync(
        uint command, ReadOnlyMemory<byte> payload, ReadOnlyMemory<byte> data = default,
        CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.UnsafeUringCommand(
                engine, Number, command, payload.Span, (nuint)payload.Length, data.Span,
                (nuint)data.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return RawResult.From(ended);
    }
}
