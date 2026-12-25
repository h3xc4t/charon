using System.Net;

namespace Charon.Tests;

[TestClass]
public sealed class StreamTests
{
    public required TestContext TestContext { get; init; }

    private static readonly EngineOptions Buffers =
        new() { StreamBuffers = 8, StreamBufferSize = 1024 };

    private static async Task<CharonSocket> ListenAsync(Engine engine, CancellationToken token)
    {
        CharonSocket listener = await engine.CreateSocketAsync(
            AddressKind.IPv4, SocketKind.Stream, SocketOptions.ReuseAddress, token);
        await listener.BindAsync(new IPEndPoint(IPAddress.Loopback, 0), token);
        await listener.ListenAsync(64, token);
        return listener;
    }

    private static async Task<CharonSocket> ConnectAsync(
        Engine engine, CharonSocket listener, CancellationToken token)
    {
        CharonSocket client = await engine.CreateSocketAsync(
            AddressKind.IPv4, cancellationToken: token);
        await client.ConnectAsync(listener.LocalAddress(), token);
        return client;
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task AllItemsInOrder()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new(Buffers);
        CharonSocket listener = await ListenAsync(engine, token);
        // More than wait for the loop.
        List<CharonSocket> clients = [];
        for (int i = 0; i < 40; i++)
        {
            clients.Add(await ConnectAsync(engine, listener, token));
        }

        List<CharonSocket> servers = [];
        await foreach (CharonSocket server in listener.AcceptStreamAsync(token))
        {
            servers.Add(server);
            if (servers.Count == clients.Count)
            {
                break;
            }
        }

        // Nothing uses it any more.
        listener.Dispose();
        byte[] sent = [.. Enumerable.Range(0, 200_000).Select(i => (byte)(i % 251))];
        CharonSocket client = clients[0];
        Address name = client.LocalAddress();
        CharonSocket peer = servers.First(server => server.PeerAddress() == name);
        Task writing = Task.Run(
            async () =>
            {
                ReadOnlyMemory<byte> rest = sent;
                while (!rest.IsEmpty)
                {
                    rest = rest[await client.File.WriteAsync(rest, null, token)..];
                }

                await client.ShutdownAsync(Directions.Send, token);
            },
            token);
        List<byte> received = [];
        await foreach (byte[] part in peer.ReceiveStreamAsync(token))
        {
            received.AddRange(part);
            if (received.Count % 5 == 0)
            {
                await Task.Delay(1, token);
            }
        }

        await writing;
        CollectionAssert.AreEqual(sent, received.ToArray());
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task TheTokenAndTheEngineEndAStream()
    {
        CancellationToken token = TestContext.CancellationToken;
        Engine engine = new(Buffers);
        using CharonPipe pipe = await engine.CreatePipeAsync(token);
        Assert.AreEqual(4, await pipe.Writer.WriteAsync("pipe"u8.ToArray(), null, token));
        using CancellationTokenSource source = new();
        int parts = 0;
        _ = await Assert.ThrowsExactlyAsync<OperationCanceledException>(
            async () =>
            {
                await foreach (byte[] part in pipe.Reader.ReadStreamAsync(source.Token))
                {
                    CollectionAssert.AreEqual("pipe"u8.ToArray(), part);
                    parts++;
                    await source.CancelAsync();
                }
            });
        Assert.AreEqual(1, parts);

        IAsyncEnumerator<byte[]> rest = pipe.Reader.ReadStreamAsync(token).GetAsyncEnumerator(token);
        Task<bool> waiting = rest.MoveNextAsync().AsTask();
        await engine.DisposeAsync();
        CharonException ended = await Assert.ThrowsExactlyAsync<CharonException>(() => waiting);
        Assert.AreEqual(ErrorKind.Canceled, ended.Kind);
        await rest.DisposeAsync();
    }

    /// <summary>More items than the loop takes before it gives new credit.</summary>
    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task AnEndedEngineStillGivesWhatArrived()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        CharonSocket listener = await ListenAsync(engine, token);
        for (int i = 0; i < 12; i++)
        {
            _ = await ConnectAsync(engine, listener, token);
        }

        int taken = 0;
        CharonException ended = await Assert.ThrowsExactlyAsync<CharonException>(
            async () =>
            {
                await foreach (CharonSocket server in listener.AcceptStreamAsync(token))
                {
                    if (++taken == 1)
                    {
                        // The others arrive.
                        await Task.Delay(50, token);
                        await engine.DisposeAsync();
                    }
                }
            });
        Assert.AreEqual(ErrorKind.Canceled, ended.Kind);
        Assert.AreEqual(12, taken);
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task LeavingTheLoopClosesWhatArrived()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        CharonSocket listener = await ListenAsync(engine, token);
        List<CharonSocket> clients = [];
        for (int i = 0; i < 4; i++)
        {
            clients.Add(await ConnectAsync(engine, listener, token));
        }

        await foreach (CharonSocket server in listener.AcceptStreamAsync(token))
        {
            server.Dispose();
            // The others arrive.
            await Task.Delay(20, token);
            break;
        }

        CharonException refused = await Assert.ThrowsExactlyAsync<CharonException>(
            async () =>
            {
                await foreach (byte[] part in listener.ReceiveStreamAsync(token))
                {
                    Assert.Fail($"{part.Length} bytes");
                }
            });
        Assert.AreEqual(ErrorKind.InvalidInput, refused.Kind);
        listener.Dispose();
        foreach (CharonSocket client in clients)
        {
            Assert.AreEqual(0, await client.ReceiveAsync(new byte[1], token));
        }
    }
}
