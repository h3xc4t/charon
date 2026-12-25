using Charon.Interop;

namespace Charon;

/// <summary>How to open a file.</summary>
[Flags]
public enum OpenModes
{
    /// <summary>Neither. The engine refuses it.</summary>
    None = 0,

    /// <summary>For reading.</summary>
    Read = 1,

    /// <summary>For writing.</summary>
    Write = 2,

    /// <summary>Create the file if it does not exist. Needs <see cref="Write"/>.</summary>
    Create = 4,

    /// <summary>Empty the file. Needs <see cref="Write"/>.</summary>
    Truncate = 8,

    /// <summary>Fail if the file exists. Needs <see cref="Create"/>.</summary>
    Exclusive = 16,
}

/// <summary>An open file of an engine, which closes it at the latest.</summary>
public sealed class CharonFile : IDisposable
{
    private readonly Engine _engine;
    private readonly ulong _number;
    private bool _closed;

    internal CharonFile(Engine engine, ulong number)
    {
        _engine = engine;
        _number = number;
    }

    /// <summary>Reads into the start of a buffer. 0 bytes mean the end of the file.</summary>
    /// <param name="buffer">It is written just before the task ends.</param>
    /// <param name="offset">
    /// Where to read, or null for the file's own position. Windows refuses that for a file that
    /// has offsets.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes.</returns>
    public async Task<int> ReadAsync(
        Memory<byte> buffer, long? offset, CancellationToken cancellationToken = default)
    {
        ulong position = Position(offset);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.Read(
                engine, _number, position, (nuint)buffer.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        ended.Data.CopyTo(buffer);
        return ended.Data.Length;
    }

    /// <summary>Writes a copy of the data, which may change once this returns.</summary>
    /// <param name="data">What to write.</param>
    /// <param name="offset">
    /// Where to write, or null for the file's own position. Windows refuses that for a file that
    /// has offsets.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes written, maybe fewer.</returns>
    public async Task<int> WriteAsync(
        ReadOnlyMemory<byte> data, long? offset, CancellationToken cancellationToken = default)
    {
        ulong position = Position(offset);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.Write(
                engine, _number, position, data.Span, (nuint)data.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>
    /// Closes the file. A second call does nothing, and neither does one after the engine.
    /// </summary>
    /// <exception cref="CharonException">
    /// <see cref="ErrorKind.Busy"/>: an operation still uses the file, which stays open.
    /// </exception>
    public void Dispose()
    {
        if (_closed || _engine.IsDisposed)
        {
            return;
        }

        try
        {
            _engine.Close(_number);
        }
        catch (ObjectDisposedException)
        {
            // The engine has closed it.
        }
        catch (CharonException failure) when (failure.Kind == ErrorKind.Closed)
        {
            // The same, a moment earlier.
        }

        _closed = true;
    }

    private static ulong Position(long? offset)
    {
        if (offset is not long position)
        {
            return Native.CurrentPosition;
        }

        ArgumentOutOfRangeException.ThrowIfNegative(position, nameof(offset));
        return (ulong)position;
    }
}
