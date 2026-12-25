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

    /// <summary>
    /// Go around the system's cache, which demands aligned offsets and sizes. This mode and those
    /// after it are only for <see cref="Engine.OpenAsync"/>.
    /// </summary>
    Direct = 1 << 5,

    /// <summary>The file will be read from start to end.</summary>
    Sequential = 1 << 6,

    /// <summary>The file will be read in no order.</summary>
    Random = 1 << 7,

    /// <summary>Fail if the path leaves the file system where it starts.</summary>
    SameFileSystem = 1 << 8,

    /// <summary>
    /// Fail if the path goes through a link that the system makes up, such as those in /proc.
    /// </summary>
    NoMagicLinks = 1 << 9,

    /// <summary>Fail if any part of the path is a symbolic link.</summary>
    NoSymbolicLinks = 1 << 10,

    /// <summary>Fail if the path leaves the directory where it starts.</summary>
    Beneath = 1 << 11,

    /// <summary>Treat the directory where the path starts as the root directory.</summary>
    InRoot = 1 << 12,
}

/// <summary>An open file or directory of an engine, which closes it at the latest.</summary>
public sealed partial class CharonFile : IDisposable
{
    private readonly Engine _engine;
    private bool _closed;

    internal CharonFile(Engine engine, ulong number)
    {
        _engine = engine;
        Number = number;
    }

    internal ulong Number { get; }

    /// <summary>A path that starts at this directory.</summary>
    public Location At(string path) => new(this, path);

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
                engine, Number, position, (nuint)buffer.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        ended.Data.CopyTo(buffer);
        return ended.Data.Length;
    }

    /// <summary>
    /// Reads a pipe or a device with one operation until its end. It needs
    /// <see cref="EngineOptions.StreamBuffers"/>.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The loop still gets what has arrived, and then the exception.
    /// </param>
    /// <returns>The data. Leaving the loop early loses what has arrived.</returns>
    public IAsyncEnumerable<byte[]> ReadStreamAsync(
        CancellationToken cancellationToken = default) =>
        _engine.BytesAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.ReadStream(
                engine, Number, Engine.StreamWindow, tag, out operation),
            cancellationToken);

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
                engine, Number, position, data.Span, (nuint)data.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>The most parts of one vectored operation.</summary>
    public const int MaxParts = 16;

    /// <summary>Reads into several buffers, filled from first to last.</summary>
    /// <param name="buffers">
    /// Where the bytes go: 1 to <see cref="MaxParts"/> buffers, none of them empty.
    /// </param>
    /// <param name="offset">
    /// Where to read, or null for the file's own position. Windows refuses that for a file that
    /// has offsets.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes. 0 is the end of the file.</returns>
    public async Task<int> ReadVectoredAsync(
        IReadOnlyList<Memory<byte>> buffers,
        long? offset,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(buffers);
        ulong position = Position(offset);
        Memory<byte>[] into = [.. buffers];
        nuint[] lengths = Array.ConvertAll(into, buffer => (nuint)buffer.Length);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.ReadVectored(
                engine, Number, position, lengths, (nuint)lengths.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        foreach ((byte[] part, Memory<byte> buffer) in (ended.Parts ?? []).Zip(into))
        {
            part.CopyTo(buffer);
        }

        return (int)ended.Transferred;
    }

    /// <summary>
    /// Writes a copy of several parts, from first to last. They may change once this returns.
    /// </summary>
    /// <param name="parts">
    /// What to write: 1 to <see cref="MaxParts"/> parts, none of them empty.
    /// </param>
    /// <param name="offset">
    /// Where to write, or null for the file's own position. Windows refuses that for a file that
    /// has offsets.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes written, maybe fewer.</returns>
    public async Task<int> WriteVectoredAsync(
        IReadOnlyList<ReadOnlyMemory<byte>> parts,
        long? offset,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        ulong position = Position(offset);
        ReadOnlyMemory<byte>[] data = [.. parts];
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.WriteVectored(
                engine, Number, position, data, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>
    /// Copies bytes from another file of the same engine inside the system. Linux and FreeBSD only.
    /// </summary>
    /// <param name="offset">Where to write, or null for the file's own position.</param>
    /// <param name="source">The file to read.</param>
    /// <param name="sourceOffset">Where to read, or null for that file's own position.</param>
    /// <param name="length">The most bytes to copy.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes copied. 0 is the end of the source.</returns>
    public async Task<int> CopyRangeAsync(
        long? offset,
        CharonFile source,
        long? sourceOffset,
        int length,
        CancellationToken cancellationToken = default)
    {
        CheckSource(source, length);
        ulong to = Position(offset);
        ulong from = Position(sourceOffset);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.CopyRange(
                engine, source.Number, from, Number, to, (uint)length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>
    /// Moves bytes from another file of the same engine inside the system. One of the two is a pipe.
    /// It waits while the input is empty or the output is full. Linux only.
    /// </summary>
    /// <param name="offset">Where to write, or null for a pipe or the file's own position.</param>
    /// <param name="source">The file to read.</param>
    /// <param name="sourceOffset">Where to read, or null for a pipe or that file's own position.</param>
    /// <param name="length">The most bytes to move.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes moved. 0 is the end of the source.</returns>
    public async Task<int> SpliceAsync(
        long? offset,
        CharonFile source,
        long? sourceOffset,
        int length,
        CancellationToken cancellationToken = default)
    {
        CheckSource(source, length);
        ulong to = Position(offset);
        ulong from = Position(sourceOffset);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.Splice(
                engine, source.Number, from, Number, to, (uint)length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>
    /// Moves up to <paramref name="length"/> bytes from another file of the same engine, by the
    /// best way that the system has. Each of the two is a file, a pipe, a stream socket or a
    /// device. If the system cannot move the bytes itself, they go through a buffer of the engine,
    /// at most 16 KiB of them at a time. A file needs an offset and must not be open for direct
    /// I/O. A pipe, a socket or a device has no offset. If it is canceled or fails, bytes that it
    /// took from a pipe, a socket or a device can be lost.
    /// </summary>
    /// <param name="offset">Where to write, or null for a pipe, a socket or a device.</param>
    /// <param name="source">The file to read.</param>
    /// <param name="sourceOffset">Where to read, or null for a pipe, a socket or a device.</param>
    /// <param name="length">The most bytes to move.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes moved. 0 is the end of the source.</returns>
    public async Task<int> TransferAsync(
        long? offset,
        CharonFile source,
        long? sourceOffset,
        int length,
        CancellationToken cancellationToken = default)
    {
        CheckSource(source, length);
        ulong to = Position(offset);
        ulong from = Position(sourceOffset);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.Transfer(
                engine, source.Number, from, Number, to, (uint)length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>
    /// Copies bytes from one pipe to this one. They stay in the first. Otherwise it is like
    /// <see cref="SpliceAsync"/>.
    /// </summary>
    /// <param name="source">The pipe to read.</param>
    /// <param name="length">The most bytes to copy.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes copied. 0 is the end of the source.</returns>
    public async Task<int> TeeAsync(
        CharonFile source, int length, CancellationToken cancellationToken = default)
    {
        CheckSource(source, length);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.Tee(
                engine, source.Number, Number, (uint)length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    private void CheckSource(CharonFile source, int length)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        if (source._engine != _engine)
        {
            throw new CharonException(ErrorKind.InvalidInput);
        }
    }

    /// <summary>What direct I/O on this file needs.</summary>
    /// <returns>Null if the file was opened without <see cref="OpenModes.Direct"/>.</returns>
    public Alignment? DirectAlignment()
    {
        RawAlignment found = _engine.DirectAlignment(Number);
        return found.Offset == 0
            ? null
            : new Alignment(
                (long)found.Offset,
                (long)found.Length,
                found.MaxLength == 0 ? null : (long)found.MaxLength);
    }

    /// <summary>Waits until a socket, pipe or device is ready.</summary>
    /// <param name="interest">What to wait for: one or more of read, priority and write.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>What holds.</returns>
    public async Task<ReadyStates> PollAsync(
        ReadyStates interest, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Poll(engine, Number, (uint)interest, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (ReadyStates)ended.Value;
    }

    /// <summary>Writes the file through to storage.</summary>
    /// <param name="dataOnly">Whether metadata that reading the data does not need may stay behind.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SyncAsync(
        bool dataOnly = false, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Sync(engine, Number, dataOnly ? 1u : 0u, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Writes a range to storage. It covers no metadata, so the data may not survive a power
    /// failure.
    /// </summary>
    /// <param name="range">The range.</param>
    /// <param name="steps">What to do, in the order of the enumeration.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SyncRangeAsync(
        ByteRange range, SyncSteps steps, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SyncRange(engine, Number, range.Offset, range.Size, (uint)steps, tag, out operation),
            cancellationToken);
    }

    /// <summary>Reserves, releases or zeroes the space of a range.</summary>
    /// <param name="range">The range, whose size must not be 0.</param>
    /// <param name="how">What to do.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task AllocateAsync(
        ByteRange range, Allocation how, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Allocate(engine, Number, range.Offset, range.Size, (uint)how, tag, out operation),
            cancellationToken);
    }

    /// <summary>Sets the length. What is added reads as zeros.</summary>
    /// <param name="size">The length.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task TruncateAsync(
        ulong size, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Truncate(engine, Number, size, tag, out operation),
            cancellationToken);
    }

    /// <summary>Tells the system how a range will be used.</summary>
    /// <param name="range">The range.</param>
    /// <param name="advice">How.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task AdviseAsync(
        ByteRange range, Advice advice, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Advise(engine, Number, range.Offset, range.Size, (uint)advice, tag, out operation),
            cancellationToken);
    }

    /// <summary>Locks a range until it is unlocked or the file is closed.</summary>
    /// <param name="range">The range.</param>
    /// <param name="modes">How to lock.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task LockAsync(
        ByteRange range, LockModes modes = LockModes.None, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Lock(engine, Number, range.Offset, range.Size, (uint)modes, tag, out operation),
            cancellationToken);
    }

    /// <summary>Releases a lock.</summary>
    /// <param name="range">As it was locked.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task UnlockAsync(
        ByteRange range, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Unlock(engine, Number, range.Offset, range.Size, tag, out operation),
            cancellationToken);
    }

    /// <summary>Reads an extended attribute.</summary>
    /// <param name="name">The name of the attribute.</param>
    /// <param name="size">The most bytes that its value may have.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task<byte[]> GetAttributeAsync(
        string name, int size, CancellationToken cancellationToken = default) =>
        _engine.GetAttributeAsync(Number, "", name, size, cancellationToken);

    /// <summary>Writes a copy of the value to an extended attribute.</summary>
    /// <param name="name">The name of the attribute.</param>
    /// <param name="value">Its value.</param>
    /// <param name="mode">Whether it may or must exist.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SetAttributeAsync(
        string name,
        ReadOnlyMemory<byte> value,
        AttributeMode mode = AttributeMode.Set,
        CancellationToken cancellationToken = default) =>
        _engine.SetAttributeAsync(Number, "", name, value, mode, cancellationToken);

    /// <summary>
    /// Closes the file on the engine, and tells what the system reports only then.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task CloseAsync(CancellationToken cancellationToken = default)
    {
        _ = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Close(engine, Number, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        _closed = true;
    }

    /// <summary>
    /// Uses a file that is a socket, such as one that was received. Dispose of one of the two.
    /// </summary>
    /// <returns>The socket.</returns>
    public CharonSocket AsSocket() => new(_engine, this);

    /// <summary>Notes that the engine closes the file.</summary>
    internal void Forget() => _closed = true;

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
            _engine.Close(Number);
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

    /// <summary>Its number, for an operation of that engine.</summary>
    internal ulong NumberFor(Engine user) => ReferenceEquals(user, _engine)
        ? Number
        : throw new ArgumentException("The file belongs to another engine.");

    internal static ulong Position(long? offset)
    {
        if (offset is not long position)
        {
            return Native.CurrentPosition;
        }

        ArgumentOutOfRangeException.ThrowIfNegative(position, nameof(offset));
        return (ulong)position;
    }
}
