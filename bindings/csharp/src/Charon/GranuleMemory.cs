using Charon.Interop;

namespace Charon;

/// <summary>
/// How a granule will be used. macOS and the BSDs have only <see cref="WillNeed"/>.
/// </summary>
public enum MemoryAdvice
{
    /// <summary>No advice, which is refused.</summary>
    None = 0,

    /// <summary>It will be used soon.</summary>
    WillNeed = 1,

    /// <summary>Its bytes are not needed. It then reads as zero.</summary>
    DontNeed = 2,

    /// <summary>Take its pages first when memory is short.</summary>
    Cold = 3,

    /// <summary>Move its pages out now.</summary>
    PageOut = 4,

    /// <summary>Make every page ready to read now.</summary>
    PopulateRead = 5,

    /// <summary>Make every page ready to write now.</summary>
    PopulateWrite = 6,

    /// <summary>Use huge pages if possible.</summary>
    HugePages = 7,

    /// <summary>Never use huge pages.</summary>
    NoHugePages = 8,
}

/// <summary>
/// Address space that <see cref="Engine.Reserve"/> reserved, in granules of one size. A granule is a
/// buffer that the engine keeps. While an operation uses it, others fail with
/// <see cref="ErrorKind.Busy"/>. The address space stays until the engine is disposed of.
/// </summary>
public sealed class GranuleMemory
{
    private readonly Engine _engine;
    private readonly ulong _number;

    internal GranuleMemory(Engine engine, ulong number)
    {
        _engine = engine;
        _number = number;
    }

    /// <summary>
    /// Puts memory behind granules that have nothing behind them. It reads as zero. Except on Linux
    /// and Windows this needs <see cref="Quirks.LazyCommit"/>.
    /// </summary>
    /// <param name="first">The first granule.</param>
    /// <param name="count">How many.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task CommitAsync(uint first, uint count = 1, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Commit(engine, _number, first, count, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Takes the memory of granules away. Their bytes are lost. Except on Linux and Windows this
    /// needs <see cref="Quirks.DecommitMayLoseGranules"/>.
    /// </summary>
    /// <param name="first">The first granule.</param>
    /// <param name="count">How many.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task DecommitAsync(uint first, uint count = 1, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Decommit(engine, _number, first, count, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Maps a file into granules that were reserved for files. What is read into them changes the
    /// file. Except on Linux and Windows this needs <see cref="Quirks.MapMayLoseGranules"/>.
    /// </summary>
    /// <param name="file">It is open to read and write.</param>
    /// <param name="offset">
    /// A multiple of the size of a page, and of 65536 on Windows.
    /// </param>
    /// <param name="first">The first granule.</param>
    /// <param name="count">How many.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task MapAsync(
        CharonFile file,
        ulong offset,
        uint first,
        uint count = 1,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        ulong number = file.NumberFor(_engine);
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Map(engine, _number, first, count, number, offset, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Takes a file out of granules. The quirk is that of <see cref="MapAsync"/>.
    /// </summary>
    /// <param name="first">The first granule.</param>
    /// <param name="count">How many.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task UnmapAsync(uint first, uint count = 1, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Unmap(engine, _number, first, count, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Tells the system how a granule will be used.
    /// </summary>
    /// <param name="granule">Which.</param>
    /// <param name="advice">How.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task AdviseAsync(
        uint granule, MemoryAdvice advice, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.AdviseMemory(engine, _number, granule, (uint)advice, tag, out operation),
            cancellationToken);
    }

    /// <summary>Copies data to the start of a granule that has memory.</summary>
    /// <param name="granule">Which.</param>
    /// <param name="data">It may change once this returns.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes.</returns>
    public async Task<int> WriteAsync(
        uint granule, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.WriteMemory(
                engine, _number, granule, data.Span, (nuint)data.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>Copies the start of a granule that has memory.</summary>
    /// <param name="granule">Which.</param>
    /// <param name="buffer">It is filled just before the task ends.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes.</returns>
    public async Task<int> ReadAsync(
        uint granule, Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.ReadMemory(
                engine, _number, granule, (nuint)buffer.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        ended.Data.CopyTo(buffer);
        return ended.Data.Length;
    }

    /// <summary>Reads from a file into a granule, at most until the end of the granule.</summary>
    /// <param name="granule">Which.</param>
    /// <param name="file">The file.</param>
    /// <param name="offset">Where to read, or null for the file's own position.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes. 0 is the end of the file.</returns>
    public async Task<int> ReadFileAsync(
        uint granule, CharonFile file, long? offset, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        ulong number = file.NumberFor(_engine);
        ulong position = CharonFile.Position(offset);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.ReadToMemory(
                engine, number, position, _number, granule, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>Writes the start of a granule to a file.</summary>
    /// <param name="granule">Which.</param>
    /// <param name="size">How many bytes.</param>
    /// <param name="file">The file.</param>
    /// <param name="offset">Where to write, or null for the file's own position.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes written, maybe fewer.</returns>
    public async Task<int> WriteFileAsync(
        uint granule,
        int size,
        CharonFile file,
        long? offset,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        ArgumentNullException.ThrowIfNull(file);
        ulong number = file.NumberFor(_engine);
        ulong position = CharonFile.Position(offset);
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.WriteFromMemory(
                engine, number, position, _number, granule, (nuint)size, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }
}
