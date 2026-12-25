using Charon.Interop;

namespace Charon;

/// <summary>How a child process ended.</summary>
/// <param name="Code">The exit code, or 0 if a signal ended it.</param>
/// <param name="Signal">The system's number of the signal that ended it, or 0.</param>
public readonly record struct ChildExit(uint Code, int Signal);

/// <summary>
/// A child process that <see cref="Engine.SpawnAsync"/> started. Call <see cref="WaitAsync"/> or
/// <see cref="Release"/> once for each, or it stays a zombie on Unix.
/// </summary>
public sealed class Child
{
    private readonly Engine _engine;
    private readonly ulong _number;

    internal Child(Engine engine, ulong number, uint id)
    {
        _engine = engine;
        _number = number;
        Id = id;
    }

    /// <summary>Its number in the system.</summary>
    public long Id { get; }

    /// <summary>
    /// Waits for the end of the child. Meanwhile every other use of the child fails with
    /// <see cref="ErrorKind.Busy"/>. Cancel this first, for example to end the child after some time.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation, but not the child. The task ends once that has ended.
    /// </param>
    /// <returns>How the child ended.</returns>
    public Task<ChildExit> WaitAsync(CancellationToken cancellationToken = default) =>
        EndAsync(0, cancellationToken);

    /// <summary>As <see cref="WaitAsync"/>, but the child must still be waited for.</summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>How the child ended.</returns>
    public Task<ChildExit> ObserveAsync(CancellationToken cancellationToken = default) =>
        EndAsync(1, cancellationToken);

    private async Task<ChildExit> EndAsync(uint flags, CancellationToken cancellationToken)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.WaitChild(engine, _number, flags, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return new ChildExit((uint)ended.Value, (int)ended.Second);
    }

    /// <summary>Ends the child at once. It must still be waited for.</summary>
    public void Kill() => Send(Signal.Kill);

    /// <summary>Sends a signal. The child must still be waited for.</summary>
    /// <param name="signal">Which.</param>
    public void Send(Signal signal) => _engine.SignalChild(_number, signal);

    /// <summary>Forgets the child, which runs on.</summary>
    public void Release() => _engine.ReleaseChild(_number);
}
