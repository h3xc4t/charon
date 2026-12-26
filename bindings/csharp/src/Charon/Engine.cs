using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text;
using Charon.Interop;

namespace Charon;

/// <summary>
/// An engine on a thread of its own. Any thread may use it. Dispose of it, or its threads stay.
/// </summary>
public sealed partial class Engine : IDisposable, IAsyncDisposable
{
    private readonly EngineHandle _handle;
    private readonly ConcurrentDictionary<ulong, Action<Ended>> _pending = new();
    private readonly TaskCompletionSource _delivered =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private ulong _tags;

    /// <summary>Starts an engine.</summary>
    /// <param name="capacity">
    /// The most operations that run at once, and the most open files.
    /// </param>
    /// <param name="workers">The number of threads for calls that block.</param>
    public Engine(int capacity = 256, int workers = 4)
        : this(new EngineOptions { Capacity = capacity, Workers = workers }) { }

    /// <summary>Starts an engine.</summary>
    public Engine(EngineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Capacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Workers);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.RingEntries);
        ArgumentOutOfRangeException.ThrowIfNegative(options.ElasticWorkers);
        ArgumentOutOfRangeException.ThrowIfNegative(options.StreamBuffers);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.StreamBufferSize);
        if (Native.LibraryAbiVersion() != Native.AbiVersion)
        {
            throw new CharonException(ErrorKind.Unsupported);
        }

        Config config = new()
        {
            Size = (uint)Unsafe.SizeOf<Config>(),
            Capacity = (uint)options.Capacity,
            Workers = (uint)options.Workers,
            Quirks = (uint)options.Quirks,
            Backends = (uint)options.Backends,
            RingEntries = (uint)options.RingEntries,
            ElasticWorkers = (uint)options.ElasticWorkers,
            ElasticIdleMs = Milliseconds(options.ElasticIdle),
            ReleaseGraceMs = Milliseconds(options.ReleaseGrace),
            StreamBuffers = (uint)options.StreamBuffers,
            StreamBufferSize = (uint)options.StreamBufferSize,
        };
        CharonException.ThrowIfRefused(Native.EngineNew(config, out _handle));
        new Thread(Deliver) { IsBackground = true, Name = "charon-dotnet" }.Start();
    }

    // At least one, because 0 takes the default.
    private static uint Milliseconds(TimeSpan time)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(time, TimeSpan.Zero);
        return Math.Max(1, checked((uint)time.TotalMilliseconds));
    }

    /// <summary>Whether this engine can run an operation of charon, such as "Read".</summary>
    public bool Supports(string operation)
    {
        byte[] name = Encoding.UTF8.GetBytes(operation);
        CharonException.ThrowIfRefused(
            Native.EngineSupports(_handle, name, (nuint)name.Length, out byte yes));
        return yes != 0;
    }

    /// <summary>Reserves address space. It takes no memory yet.</summary>
    /// <param name="granule">
    /// The size of a granule: a power of two and at least a page of the system. On Windows it is at
    /// least 65536 for files.
    /// </param>
    /// <param name="count">How many granules.</param>
    /// <param name="files">
    /// The granules are for <see cref="GranuleMemory.MapAsync"/>. Only the system reads and writes them:
    /// <see cref="GranuleMemory.ReadAsync"/> and <see cref="GranuleMemory.WriteAsync"/> refuse them.
    /// </param>
    /// <returns>The memory. An engine has at most 16 of them.</returns>
    public GranuleMemory Reserve(int granule, uint count, bool files = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(granule);
        CharonException.ThrowIfRefused(
            Native.Reserve(_handle, (nuint)granule, count, files ? 1u : 0u, out ulong number));
        return new GranuleMemory(this, number);
    }

    /// <summary>Opens a file. The calling thread waits for the system to do so.</summary>
    public CharonFile Open(string path, OpenModes modes = OpenModes.Read)
    {
        byte[] name = Encoding.UTF8.GetBytes(path);
        CharonException.ThrowIfRefused(
            Native.FileOpen(_handle, name, (nuint)name.Length, (uint)modes, out ulong file));
        return new CharonFile(this, file);
    }

    /// <summary>Ends after the time.</summary>
    /// <param name="time">
    /// How long. <see cref="Timeout.InfiniteTimeSpan"/> has no end, and other negative ones are
    /// refused.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task SleepAsync(TimeSpan time, CancellationToken cancellationToken = default)
    {
        ulong nanoseconds = Nanoseconds(time);
        _ = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Sleep(engine, nanoseconds, tag, out operation),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Cancels what runs, waits for that, and closes the files. A second call does nothing.
    /// </summary>
    public void Dispose()
    {
        Shutdown();
        _delivered.Task.GetAwaiter().GetResult();
    }

    /// <summary>Like <see cref="Dispose"/>, without blocking a thread.</summary>
    public async ValueTask DisposeAsync()
    {
        Shutdown();
        await _delivered.Task.ConfigureAwait(false);
    }

    internal void Close(ulong file) =>
        CharonException.ThrowIfRefused(Native.FileClose(_handle, file));

    internal void SignalChild(ulong child, Signal signal) =>
        CharonException.ThrowIfRefused(Native.SignalChild(_handle, child, (uint)signal));

    internal void ReleaseChild(ulong child) =>
        CharonException.ThrowIfRefused(Native.ReleaseChild(_handle, child));

    internal bool IsDisposed => _handle.IsClosed;

    internal RawAlignment DirectAlignment(ulong file)
    {
        CharonException.ThrowIfRefused(
            Native.DirectAlignment(_handle, file, out RawAlignment alignment));
        return alignment;
    }

    internal Address SocketAddress(ulong socket, bool peer)
    {
        CharonException.ThrowIfRefused(
            Native.SocketAddress(_handle, socket, peer ? 1u : 0u, out RawAddress address));
        return Address.From(address);
    }

    private static ulong Nanoseconds(TimeSpan time)
    {
        bool endless = time == Timeout.InfiniteTimeSpan;
        if (!endless)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(time, TimeSpan.Zero);
        }

        // The longest TimeSpan does not fit, and the largest number would mean no limit.
        UInt128 wanted = (UInt128)(ulong)Math.Max(time.Ticks, 0) * TimeSpan.NanosecondsPerTick;
        ulong most = ulong.MaxValue - 1;
        return endless || wanted > most ? most : (ulong)wanted;
    }

    internal async Task<Ended> RunAsync(Start start, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        // No continuation may run on the thread that delivers.
        TaskCompletionSource<Ended> source = new(TaskCreationOptions.RunContinuationsAsynchronously);
        (ulong operation, ulong tag) = Begin(start, source.SetResult, cancellationToken);
        Ended ended;
        CancellationTokenRegistration registration =
            cancellationToken.UnsafeRegister(_ => Cancel(operation, tag), null);
        await using (registration.ConfigureAwait(false))
        {
            ended = await source.Task.ConfigureAwait(false);
        }

        if (ended.Failure is not null && ended.Value != 0)
        {
            // A canceled operation can still have opened its file, socket or pipe.
            new CharonFile(this, ended.Value).Dispose();
            if (ended.Second != 0)
            {
                new CharonFile(this, ended.Second).Dispose();
            }
        }

        ThrowIfFailed(ended, cancellationToken);
        return ended;
    }

    private static void ThrowIfFailed(Ended ended, CancellationToken cancellationToken)
    {
        if (ended.Failure is not { } failure)
        {
            return;
        }

        if (failure.Kind == ErrorKind.Canceled && cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(failure.Message, failure, cancellationToken);
        }

        throw failure;
    }

    /// <summary>Starts an operation, whose completions go to the action.</summary>
    /// <returns>The number of the operation, or 0 in a chain, and its tag.</returns>
    private (ulong Operation, ulong Tag) Begin(
        Start start, Action<Ended> take, CancellationToken cancellationToken)
    {
        ulong tag = Interlocked.Increment(ref _tags);
        Chained? chain = _chain?.Engine == this ? _chain : null;
        // Before the start, because the completion may come before it returns.
        _pending[tag] = take;
        try
        {
            CharonException.ThrowIfRefused(
                start(chain?.Handle ?? _handle, tag, out ulong operation));
            chain?.Steps.Add((tag, cancellationToken));
            return (operation, tag);
        }
        catch (Exception refusal)
        {
            _ = _pending.TryRemove(tag, out _);
            chain?.Refusal ??= refusal;
            throw;
        }
    }

    private void Cancel(ulong operation, ulong tag)
    {
        try
        {
            // It fails if the operation has ended: its completion is on its way.
            _ = operation == 0 ? Native.CancelTag(_handle, tag) : Native.Cancel(_handle, operation);
        }
        catch (ObjectDisposedException)
        {
            // So has the engine.
        }
    }

    private void Shutdown()
    {
        try
        {
            // It fails only if the engine has ended.
            _ = Native.EngineShutdown(_handle);
        }
        catch (ObjectDisposedException)
        {
            // This was not the first call.
        }
    }

    private void Deliver()
    {
        while (Native.Wait(_handle, Native.Forever, out Completion completion).Kind == 0)
        {
            ulong tag = completion.Tag;
            Ended ended = Ended.From(ref completion);
            if (ended.More ? _pending.TryGetValue(tag, out Action<Ended>? take)
                : _pending.TryRemove(tag, out take))
            {
                take(ended);
            }
        }

        // Calls that run now hold references, and the last one releases the engine.
        _handle.Dispose();
        // Nothing is left here, unless the engine broke.
        foreach (ulong tag in _pending.Keys)
        {
            if (_pending.TryRemove(tag, out Action<Ended>? take))
            {
                take(new Ended(new CharonException(ErrorKind.Closed), 0, []));
            }
        }

        _delivered.SetResult();
    }

    internal delegate Status Start(EngineHandle engine, ulong tag, out ulong operation);

    /// <summary>How one operation ended.</summary>
    internal sealed record Ended(
        CharonException? Failure, uint Transferred, byte[] Data, ulong Value = 0, Found? Found = null, byte[][]? Parts = null,
        ulong Second = 0, RawAddress[]? Addresses = null, ulong[]? Files = null,
        bool More = false, RawDatagram? Datagram = null)
    {
        /// <summary>Copies what is needed, and releases the completion.</summary>
        internal static Ended From(ref Completion completion)
        {
            try
            {
                CharonException? failure =
                    completion.Outcome == Native.Completed ? null : new CharonException(completion);
                Found? found =
                    Native.CompletionMetadata(completion, out Found told).Kind == 0 ? told : null;
                RawDatagram? datagram =
                    Native.CompletionDatagram(completion, out RawDatagram details).Kind == 0 ? details : null;
                return new Ended(
                    failure, completion.Transferred, Native.Data(completion), completion.Value, found,
                    Native.Parts(completion), completion.Second, Native.Addresses(completion),
                    Native.Files(completion),
                    completion.More != 0, datagram);
            }
            catch (OutOfMemoryException)
            {
                // The other operations go on.
                return new Ended(
                    new CharonException(ErrorKind.OutOfMemory), 0, [], Native.Opened(completion),
                    More: completion.More != 0);
            }
            finally
            {
                Native.CompletionFree(ref completion);
            }
        }
    }
}
