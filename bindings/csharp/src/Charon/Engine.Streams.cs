using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Charon.Interop;

namespace Charon;

public sealed partial class Engine
{
    /// <summary>How many items wait for the loop before the engine stops a stream.</summary>
    internal const uint StreamWindow = 16;

    /// <summary>
    /// Runs an operation with several completions. Leaving the loop ends it, and closes the sockets
    /// that the loop did not get.
    /// </summary>
    internal async IAsyncEnumerable<Ended> StreamAsync(
        Start start, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        // No continuation runs on the thread that delivers: that is the default.
        Channel<Ended> items = Channel.CreateUnbounded<Ended>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
        (ulong operation, ulong tag) = Begin(
            start, item => _ = items.Writer.TryWrite(item), cancellationToken);
        bool running = true;
        try
        {
            CancellationTokenRegistration registration =
                cancellationToken.UnsafeRegister(_ => Cancel(operation, tag), null);
            await using (registration.ConfigureAwait(false))
            {
                uint taken = 0;
                while (true)
                {
                    // The token cancels the operation, and then the last item comes.
                    Ended item = await items.Reader.ReadAsync(CancellationToken.None)
                        .ConfigureAwait(false);
                    running = item.More;
                    if (item is { Failure: not null, Value: not 0 })
                    {
                        // There was no memory for the rest of it.
                        new CharonFile(this, item.Value).Dispose();
                    }

                    ThrowIfFailed(item, cancellationToken);
                    if (!running)
                    {
                        yield break;
                    }

                    yield return item;
                    if (++taken == StreamWindow / 2)
                    {
                        taken = 0;
                        Credit(operation);
                    }
                }
            }
        }
        finally
        {
            if (running)
            {
                Cancel(operation, tag);
                while (await items.Reader.ReadAsync(CancellationToken.None)
                    .ConfigureAwait(false) is { More: true } late)
                {
                    if (late.Value != 0)
                    {
                        new CharonFile(this, late.Value).Dispose();
                    }
                }
            }
        }
    }

    private void Credit(ulong operation)
    {
        try
        {
            // It fails if the stream has ended, and then it needs none.
            _ = Native.StreamCredit(_handle, operation, StreamWindow / 2);
        }
        catch (ObjectDisposedException)
        {
            // So has the engine. The items that arrived and the end are still there.
        }
    }

    internal async IAsyncEnumerable<byte[]> BytesAsync(
        Start start, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await foreach (
            Ended item in StreamAsync(start, cancellationToken).ConfigureAwait(false))
        {
            yield return item.Data;
        }
    }
}
