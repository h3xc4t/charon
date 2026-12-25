using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using Charon.Interop;

namespace Charon;

public sealed partial class Engine
{
    /// <summary>The chain that this thread collects.</summary>
    [ThreadStatic]
    private static Chained? _chain;

    /// <summary>Runs operations one after another.</summary>
    /// <remarks>
    /// <para>
    /// They start when <paramref name="start"/> has returned. Each starts once the one before it has
    /// completed in full. If one fails, is canceled or moves less than asked, the later ones fail
    /// with <see cref="ErrorKind.Canceled"/> and have no effect.
    /// </para>
    /// <para>
    /// A chain has up to 64 operations on open files, sockets, devices, memory and words, or on
    /// paths. What opens, closes or passes a file cannot be in it, nor streams, processes and
    /// computing.
    /// </para>
    /// </remarks>
    /// <example>
    /// <code>
    /// (Task&lt;int&gt; written, Task synced) = engine.Chain(
    ///     () => (file.WriteAsync(data, 0), file.SyncAsync()));
    /// await synced;
    /// </code>
    /// </example>
    /// <param name="start">
    /// Starts operations of this engine and returns their tasks as a tuple, and nothing else. It must
    /// not wait for them.
    /// </param>
    /// <returns>What <paramref name="start"/> returned.</returns>
    /// <exception cref="CharonException">The engine refused one. Then nothing starts.</exception>
    public T Chain<T>(Func<T> start)
        where T : ITuple
    {
        ArgumentNullException.ThrowIfNull(start);
        if (_chain is not null)
        {
            throw new CharonException(ErrorKind.InvalidInput);
        }

        CharonException.ThrowIfRefused(Native.ChainNew(out EngineHandle handle));
        using EngineHandle owned = handle;
        Chained chain = new(this, handle);
        _chain = chain;
        CharonException refusal = new(ErrorKind.Canceled);
        bool started = false;
        try
        {
            T tasks = start();
            _chain = null;
            if (chain.Refusal is { } first)
            {
                refusal = first as CharonException ?? refusal;
                ExceptionDispatchInfo.Throw(first);
            }

            Submit(chain, tasks.Length, ref refusal);
            started = true;
            return tasks;
        }
        finally
        {
            _chain = null;
            if (!started)
            {
                Refuse(chain, refusal);
            }
        }
    }

    /// <summary>
    /// Cancels the operation before it in a chain of two, unless that ends within the time. This one
    /// completes if the time ran out, and fails with <see cref="ErrorKind.Canceled"/> if not.
    /// </summary>
    /// <remarks>
    /// Only io_uring can do this, and not for each operation: <see cref="CharonFile.SyncAsync"/> is
    /// one that it refuses.
    /// </remarks>
    public Task DeadlineAsync(TimeSpan time, CancellationToken cancellationToken = default)
    {
        ulong nanoseconds = Nanoseconds(time);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Deadline(engine, nanoseconds, tag, out operation),
            cancellationToken);
    }

    private void Submit(Chained chain, int count, ref CharonException refusal)
    {
        try
        {
            if (count != chain.Steps.Count)
            {
                throw new CharonException(ErrorKind.InvalidInput);
            }

            ulong[] operations = new ulong[count];
            CharonException.ThrowIfRefused(
                Native.ChainSubmit(_handle, chain.Handle, operations, (nuint)count));
        }
        catch (CharonException failure)
        {
            refusal = failure;
            throw;
        }

        // Their tokens could not cancel them before.
        foreach ((ulong tag, CancellationToken token) in chain.Steps)
        {
            if (token.IsCancellationRequested)
            {
                Cancel(0, tag);
            }
        }
    }

    private void Refuse(Chained chain, CharonException refusal)
    {
        foreach ((ulong tag, _) in chain.Steps)
        {
            if (_pending.TryRemove(tag, out Action<Ended>? take))
            {
                take(new Ended(refusal, 0, []));
            }
        }
    }

    /// <summary>A chain that a thread collects.</summary>
    private sealed class Chained(Engine engine, EngineHandle handle)
    {
        internal Engine Engine { get; } = engine;

        internal EngineHandle Handle { get; } = handle;

        internal List<(ulong Tag, CancellationToken Token)> Steps { get; } = [];

        internal Exception? Refusal { get; set; }
    }
}
