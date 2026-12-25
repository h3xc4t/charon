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
    private readonly ConcurrentDictionary<ulong, TaskCompletionSource<Ended>> _pending = new();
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
        bool endless = time == Timeout.InfiniteTimeSpan;
        if (!endless)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(time, TimeSpan.Zero);
        }

        // The longest TimeSpan does not fit, and the largest number would mean no limit.
        UInt128 wanted = (UInt128)(ulong)Math.Max(time.Ticks, 0) * TimeSpan.NanosecondsPerTick;
        ulong most = ulong.MaxValue - 1;
        ulong nanoseconds = endless || wanted > most ? most : (ulong)wanted;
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

    internal async Task<Ended> RunAsync(Start start, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        // No continuation may run on the thread that delivers.
        TaskCompletionSource<Ended> source = new(TaskCreationOptions.RunContinuationsAsynchronously);
        ulong tag = Interlocked.Increment(ref _tags);
        // Before the start, because the completion may come before it returns.
        _pending[tag] = source;
        ulong operation;
        try
        {
            CharonException.ThrowIfRefused(start(_handle, tag, out operation));
        }
        catch
        {
            _ = _pending.TryRemove(tag, out _);
            throw;
        }

        Ended ended;
        CancellationTokenRegistration registration =
            cancellationToken.UnsafeRegister(_ => Cancel(operation), null);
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

        return ended.Failure switch
        {
            null => ended,
            { Kind: ErrorKind.Canceled } failure when cancellationToken.IsCancellationRequested =>
                throw new OperationCanceledException(failure.Message, failure, cancellationToken),
            CharonException failure => throw failure,
        };
    }

    private void Cancel(ulong operation)
    {
        try
        {
            // It fails if the operation has ended: its completion is on its way.
            _ = Native.Cancel(_handle, operation);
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
            Ended ended = Ended.From(ref completion);
            if (_pending.TryRemove(completion.Tag, out TaskCompletionSource<Ended>? source))
            {
                source.SetResult(ended);
            }
        }

        // Calls that run now hold references, and the last one releases the engine.
        _handle.Dispose();
        // Nothing is left here, unless the engine broke.
        foreach (ulong tag in _pending.Keys)
        {
            if (_pending.TryRemove(tag, out TaskCompletionSource<Ended>? source))
            {
                source.SetResult(new Ended(new CharonException(ErrorKind.Closed), 0, []));
            }
        }

        _delivered.SetResult();
    }

    internal delegate Status Start(EngineHandle engine, ulong tag, out ulong operation);

    /// <summary>How one operation ended.</summary>
    internal sealed record Ended(
        CharonException? Failure, uint Transferred, byte[] Data, ulong Value = 0, Found? Found = null, byte[][]? Parts = null,
        ulong Second = 0, RawAddress[]? Addresses = null)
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
                return new Ended(
                    failure, completion.Transferred, Native.Data(completion), completion.Value, found,
                    Native.Parts(completion), completion.Second, Native.Addresses(completion));
            }
            catch (OutOfMemoryException)
            {
                // The other operations go on.
                return new Ended(new CharonException(ErrorKind.OutOfMemory), 0, []);
            }
            finally
            {
                Native.CompletionFree(ref completion);
            }
        }
    }
}
