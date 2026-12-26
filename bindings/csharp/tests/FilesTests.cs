using System.Net;

namespace Charon.Tests;

[TestClass]
public sealed class FilesTests
{
    private const OpenModes Fresh = OpenModes.Write | OpenModes.Create | OpenModes.Exclusive;

    private readonly string _base = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

    public required TestContext TestContext { get; init; }

    [TestCleanup]
    public void Remove()
    {
        if (Directory.Exists(_base))
        {
            Directory.Delete(_base, recursive: true);
        }

        File.Delete(_base);
    }

    private static async Task FailsAsync(ErrorKind kind, Func<Task> action)
    {
        CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(action);
        Assert.AreEqual(kind, failure.Kind);
    }

    /// <summary>Not every system and file system has each operation.</summary>
    private static async Task<bool> OptionalAsync(Task operation)
    {
        try
        {
            await operation;
            return true;
        }
        catch (CharonException failure) when (failure.Kind == ErrorKind.Unsupported)
        {
            return false;
        }
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Vectored()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        await engine.CreateDirectoryAsync(_base, token);
        string path = Path.Combine(_base, "file");
        using CharonFile file = await engine.OpenAsync(
            path, OpenModes.Read | OpenModes.Write | OpenModes.Create, token);
        Assert.AreEqual(6, await file.WriteVectoredAsync(["one"u8.ToArray(), "two"u8.ToArray()], 0, token));
        byte[] first = new byte[4];
        byte[] second = new byte[9];
        Assert.AreEqual(6, await file.ReadVectoredAsync([first, second], 0, token));
        CollectionAssert.AreEqual("onet"u8.ToArray(), first);
        CollectionAssert.AreEqual("wo"u8.ToArray(), second[..2]);
        ReadOnlyMemory<byte>[] many = new ReadOnlyMemory<byte>[CharonFile.MaxParts + 1];
        Array.Fill(many, first);
        await FailsAsync(ErrorKind.InvalidInput, () => file.WriteVectoredAsync(many, 0, token));
        await FailsAsync(ErrorKind.InvalidInput, () => file.ReadVectoredAsync([], 0, token));

        Assert.IsNull(file.DirectAlignment());
        if (engine.Supports("CopyFileRange"))
        {
            Assert.AreEqual(3, await file.CopyRangeAsync(10, file, 0, 3, token));
        }
        else
        {
            await FailsAsync(
                ErrorKind.Unsupported, () => file.CopyRangeAsync(10, file, 0, 3, token));
        }
        Assert.AreEqual(3, await file.TransferAsync(10, file, 0, 3, token));
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task AFailedTransferTellsWhatIsLost()
    {
        CancellationToken token = TestContext.CancellationToken;
        await File.WriteAllBytesAsync(_base, [], token);
        await using Engine engine = new(new EngineOptions { Quirks = Quirks.PoolMayWait });
        using CharonFile file = engine.Open(_base, OpenModes.Read);
        using CharonPipe pipe = await engine.CreatePipeAsync(token);
        Assert.AreEqual(4, await pipe.Writer.WriteAsync("gone"u8.ToArray(), null, token));
        CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(
            () => file.TransferAsync(0, pipe.Reader, null, 4, token));
        Assert.AreEqual(0, failure.Transferred);
        // A system that moves the bytes itself refuses before it takes them.
        if (failure.Effect == Effect.None)
        {
            Assert.AreEqual(0, failure.Lost);
            byte[] left = new byte[9];
            Assert.AreEqual(4, await pipe.Reader.ReadAsync(left, null, token));
            CollectionAssert.AreEqual("gone"u8.ToArray(), left[..4]);
        }
        else
        {
            Assert.AreEqual(Effect.PartialLoss, failure.Effect);
            Assert.AreEqual(4, failure.Lost);
        }
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Sockets()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonSocket listener = await engine.CreateSocketAsync(
            AddressKind.IPv6, SocketKind.Stream, SocketOptions.ReuseAddress | SocketOptions.IPv6Only, token);
        await listener.BindAsync(new IPEndPoint(IPAddress.IPv6Loopback, 0), token);
        await listener.ListenAsync(8, token);
        using CharonSocket client = await engine.CreateSocketAsync(
            AddressKind.IPv6, cancellationToken: token);
        Assert.AreEqual(
            ErrorKind.NotConnected,
            Assert.ThrowsExactly<CharonException>(client.PeerAddress).Kind);
        await client.ConnectAsync(listener.LocalAddress(), token);
        using CharonSocket server = await listener.AcceptAsync(token);
        Assert.AreEqual(client.LocalAddress(), server.PeerAddress());

        byte[] hello = "hello"u8.ToArray();
        int sent = engine.Supports("Send")
            ? await client.SendAsync(hello, token)
            : await client.File.WriteAsync(hello, null, token);
        Assert.AreEqual(5, sent);
        if (engine.Supports("PollReady"))
        {
            ReadyStates ready = await server.File.PollAsync(ReadyStates.Read, token);
            Assert.IsTrue(ready.HasFlag(ReadyStates.Read));
        }

        byte[] buffer = new byte[100];
        Assert.AreEqual(5, await server.ReceiveAsync(buffer, token));
        CollectionAssert.AreEqual(hello, buffer[..5]);
        await client.ShutdownAsync(Directions.Send, token);
        Assert.AreEqual(0, await server.ReceiveAsync(buffer, token));

        using CancellationTokenSource brief = new(TimeSpan.FromMilliseconds(5));
        _ = await Assert.ThrowsExactlyAsync<OperationCanceledException>(
            () => listener.AcceptAsync(brief.Token));
        await FailsAsync(
            ErrorKind.InvalidInput,
            () => client.ConnectAsync(new UnixAddress(new string('a', 109)), token));
        await FailsAsync(
            ErrorKind.InvalidInput, () => client.ConnectAsync(new UnnamedAddress(), token));
        if (OperatingSystem.IsLinux())
        {
            Address name = new UnixAbstractAddress(new byte[] { 0xff, 1, (byte)(Environment.ProcessId & 0xff) });
            using CharonSocket named = await engine.CreateSocketAsync(
                AddressKind.UnixAbstract, SocketKind.Stream, cancellationToken: token);
            await named.BindAsync(name, token);
            Assert.AreEqual(name, named.LocalAddress());
        }
    }

    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Files_and_sockets_arrive()
    {
        CancellationToken token = TestContext.CancellationToken;
        // A relative path, because the system limits its length.
        const string path = "passing.socket";
        File.Delete(path);
        await using Engine engine = new(new EngineOptions
        {
            Quirks = Quirks.RecvHandlesLateCloexec | Quirks.UnixPathConnectMayBlock,
        });
        using CharonSocket listener = await engine.CreateSocketAsync(AddressKind.Unix, cancellationToken: token);
        using CharonSocket client = await engine.CreateSocketAsync(AddressKind.Unix, cancellationToken: token);
        await listener.BindAsync(new UnixAddress(path), token);
        await listener.ListenAsync(1, token);
        await client.ConnectAsync(new UnixAddress(path), token);
        File.Delete(path);
        using CharonSocket server = await listener.AcceptAsync(token);
        using CharonPipe pipe = await engine.CreatePipeAsync(token);
        await client.SendFilesAsync(200, [pipe.Writer, client.File], token);
        pipe.Writer.Dispose();
        byte[] hello = "hello"u8.ToArray();
        byte[] buffer = new byte[9];
        using (ReceivedFiles? received = await server.ReceiveFilesAsync(cancellationToken: token))
        {
            Assert.IsNotNull(received);
            Assert.AreEqual(200, received.Marker);
            Assert.HasCount(2, received.Files);
            Assert.AreEqual(5, await received.Files[0].WriteAsync(hello, null, token));
            received.Files[0].Dispose();
            Assert.AreEqual(5, await pipe.Reader.ReadAsync(buffer, null, token));
            CollectionAssert.AreEqual(hello, buffer[..5]);
            Assert.AreEqual(0, await pipe.Reader.ReadAsync(buffer, null, token));
            await received.Files[1].AsSocket().ShutdownAsync(Directions.Send, token);
        }

        Assert.IsNull(await server.ReceiveFilesAsync(1, token));
        await server.SendFilesAsync(0, [client.File, client.File], token);
        await FailsAsync(ErrorKind.LimitReached, () => client.ReceiveFilesAsync(1, token));
        await FailsAsync(ErrorKind.InvalidInput, () => client.ReceiveFilesAsync(17, token));
        await FailsAsync(ErrorKind.InvalidInput, () => server.SendFilesAsync(0, [], token));
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Zero_copy_sends()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new(new EngineOptions { Quirks = Quirks.CopyZeroCopySend });
        using CharonSocket socket = await engine.CreateSocketAsync(
            AddressKind.IPv4, SocketKind.Datagram, cancellationToken: token);
        await socket.BindAsync(new IPEndPoint(IPAddress.Loopback, 0), token);
        Address own = socket.LocalAddress();
        byte[] buffer = new byte[9];
        await socket.SendToZeroCopyAsync("to"u8.ToArray(), own, token);
        Assert.AreEqual(2, (await socket.ReceiveFromAsync(buffer, token)).Length);
        await socket.ConnectAsync(own, token);
        await socket.SendToZeroCopyAsync("peer"u8.ToArray(), null, token);
        Assert.AreEqual(4, (await socket.ReceiveFromAsync(buffer, token)).Length);
        Assert.AreEqual(5, await socket.SendZeroCopyAsync("hello"u8.ToArray(), token));
        Assert.AreEqual(5, (await socket.ReceiveFromAsync(buffer, token)).Length);
        CollectionAssert.AreEqual("hello"u8.ToArray(), buffer[..5]);
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Datagrams_names_and_options()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new(new EngineOptions { Quirks = Quirks.DnsMayBlock });
        IReadOnlyList<Address> found = await engine.ResolveAsync("127.0.0.1", 7, cancellationToken: token);
        Address expected = new IPEndPoint(IPAddress.Loopback, 7);
        Assert.AreEqual(expected, found[0]);
        await FailsAsync(
            ErrorKind.InvalidInput, () => engine.ResolveAsync("a", 0, AddressKind.Unix, token));

        using CharonSocket stream = await engine.CreateSocketAsync(
            AddressKind.IPv4, cancellationToken: token);
        await stream.SetOptionAsync(StreamOption.TimeToLive, 9, token);
        await stream.SetOptionAsync(StreamOption.ReceiveLow, 2, token);
        await FailsAsync(
            ErrorKind.InvalidInput, () => stream.SetOptionAsync(NameOption.Congestion, "", token));
        if (OperatingSystem.IsLinux())
        {
            await stream.SetOptionAsync(NameOption.Congestion, "cubic", token);
        }
        else
        {
            await FailsAsync(
                ErrorKind.Unsupported, () => stream.SetOptionAsync(NameOption.TcpStack, "freebsd", token));
        }

        await stream.SetOptionAsync(StreamOption.Linger, CharonSocket.LingerOff, token);
        await FailsAsync(
            ErrorKind.InvalidInput, () => stream.SetOptionAsync(StreamOption.TimeToLive, 256, token));

        Task<CharonSocket> CreateAsync(SocketKind kind, params SocketSetting[] settings) =>
            engine.CreateSocketAsync(AddressKind.IPv4, kind, SocketOptions.None, settings, token);
        SocketSetting probes = new(StreamOption.KeepAliveCount, 4);
        (await CreateAsync(SocketKind.Stream, probes, new(StreamOption.NoDelay, 1))).Dispose();
        SocketSetting device = new(NameOption.Device, "lo");
        if (OperatingSystem.IsLinux())
        {
            (await CreateAsync(SocketKind.Stream, device)).Dispose();
        }
        else
        {
            await FailsAsync(ErrorKind.Unsupported, () => CreateAsync(SocketKind.Stream, device));
        }

        SocketSetting[][] refused =
        [
            [probes, probes],
            [new(StreamOption.MulticastTtl, 256)],
            [new(NameOption.Device, "")],
            [SocketSetting.MulticastGroup(IPAddress.Parse("10.1.2.3"))],
        ];
        foreach (SocketSetting[] wrong in refused)
        {
            await FailsAsync(ErrorKind.InvalidInput, () => CreateAsync(SocketKind.Stream, wrong));
        }

        (await CreateAsync(
            SocketKind.Datagram,
            SocketSetting.MulticastGroup(IPAddress.Parse("239.1.2.3"), 0x7f000001))).Dispose();

        using CharonSocket receiver = await CreateAsync(
            SocketKind.Datagram,
            new SocketSetting(StreamOption.ReportHopLimit, 1),
            new SocketSetting(StreamOption.ReportTrafficClass, 1),
            new SocketSetting(StreamOption.ReportTimestamp, 1),
            new SocketSetting(StreamOption.ReportDestination, 1));
        Address home = new IPEndPoint(IPAddress.Loopback, 0);
        await receiver.BindAsync(home, token);
        SocketSetting ttl = new(StreamOption.TimeToLive, 9);
        using CharonSocket sender = await (OperatingSystem.IsLinux()
            ? CreateAsync(SocketKind.Datagram, ttl, new SocketSetting(StreamOption.TransmitReports, 1))
            : CreateAsync(SocketKind.Datagram, ttl));
        await sender.SendMessageAsync(
            "hello"u8.ToArray(), receiver.LocalAddress(), new SendDetails { Source = IPAddress.Loopback }, token);
        Datagram message = await receiver.ReceiveFromAsync(new byte[9], token);
        Assert.AreEqual(5, message.Length);
        Assert.AreEqual(9u, message.Details.HopLimit);
        Assert.AreEqual(0u, message.Details.TrafficClass);
        Assert.AreEqual(home, message.Details.Destination);
        Assert.AreEqual(0u, message.Details.SegmentSize);
        DateTimeOffset start = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        Assert.IsTrue(message.Details.Timestamp > start);
        if (OperatingSystem.IsLinux())
        {
            TransmitReport? report = await sender.ReceiveTransmitReportAsync(token);
            Assert.AreEqual(0u, report?.Id);
            Assert.IsTrue(report?.Time > start);
        }
        else
        {
            await FailsAsync(ErrorKind.Unsupported, () => sender.ReceiveTransmitReportAsync(token));
        }

        await FailsAsync(
            ErrorKind.InvalidInput,
            () => sender.SendMessageAsync(default, null, new SendDetails { NetworkInterface = 1 }, token));

        using CharonSocket socket = await engine.CreateSocketAsync(
            AddressKind.IPv4, SocketKind.Datagram, cancellationToken: token);
        await socket.BindAsync(new IPEndPoint(IPAddress.Loopback, 0), token);
        Address own = socket.LocalAddress();
        await socket.SendToAsync("hello"u8.ToArray(), own, token);
        byte[] buffer = new byte[2];
        Assert.AreEqual(new Datagram(2, own, true, default), await socket.ReceiveFromAsync(buffer, token));
        CollectionAssert.AreEqual("he"u8.ToArray(), buffer);
        await socket.ConnectAsync(own, token);
        await socket.SendToAsync(ReadOnlyMemory<byte>.Empty, null, token);
        Assert.AreEqual(0, (await socket.ReceiveFromAsync(buffer, token)).Length);
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Pipes()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new(new EngineOptions { Capacity = 4, Quirks = Quirks.PoolMayWait });
        for (int turn = 0; turn < 200; turn++)
        {
            using CancellationTokenSource source = new();
            Task<CharonPipe> making = engine.CreatePipeAsync(source.Token);
            if (turn % 2 == 0)
            {
                await Task.Yield();
            }

            await source.CancelAsync();
            try
            {
                (await making).Dispose();
            }
            catch (OperationCanceledException)
            {
                // The usual end.
            }
        }

        using CharonPipe one = await engine.CreatePipeAsync(token);
        using CharonPipe two = await engine.CreatePipeAsync(token);
        await FailsAsync(ErrorKind.Busy, () => engine.CreatePipeAsync(token));
        Assert.AreEqual(4, await one.Writer.WriteAsync("pipe"u8.ToArray(), null, token));
        byte[] buffer = new byte[100];
        if (engine.Supports("Splice"))
        {
            Assert.AreEqual(4, await two.Writer.TeeAsync(one.Reader, 100, token));
            Assert.AreEqual(4, await two.Writer.SpliceAsync(null, one.Reader, null, 100, token));
            Assert.AreEqual(8, await two.Reader.ReadAsync(buffer, null, token));
            CollectionAssert.AreEqual("pipepipe"u8.ToArray(), buffer[..8]);
        }
        else
        {
            await FailsAsync(ErrorKind.Unsupported, () => two.Writer.TeeAsync(one.Reader, 100, token));
            Assert.AreEqual(4, await one.Reader.ReadAsync(buffer, null, token));
        }
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Paths_start_at_an_open_directory()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        await engine.CreateDirectoryAsync(_base, token);
        using CharonFile top = await engine.OpenAsync(_base, cancellationToken: token);
        await engine.CreateDirectoryAsync(top.At("d"), token);
        using CharonFile file = await engine.OpenAsync(top.At("a"), Fresh, token);
        await FailsAsync(ErrorKind.AlreadyExists, () => engine.OpenAsync(top.At("a"), Fresh, token));
        await FailsAsync(
            ErrorKind.NotADirectory, () => engine.CreateDirectoryAsync(file.At("b"), token));
        await file.TruncateAsync(12, token);
        await file.SyncAsync(dataOnly: true, token);
        await file.SyncAsync(cancellationToken: token);
        FileMetadata found = await engine.GetMetadataAsync(top.At("a"), cancellationToken: token);
        Assert.AreEqual(12UL, found.Size);
        Assert.AreEqual(FileKind.RegularFile, found.Kind);
        Assert.IsNotNull(found.Modified);
        await file.CloseAsync(token);
        await FailsAsync(ErrorKind.BadDescriptor, () => file.CloseAsync(token));

        await engine.RenameAsync(top.At("a"), top.At("b"), token);
        await engine.LinkAsync(top.At("b"), top.At("c"), cancellationToken: token);
        if (!OperatingSystem.IsWindows())
        {
            await engine.CreateSymbolicLinkAsync(top.At("s"), "b", token);
            FileMetadata link =
                await engine.GetMetadataAsync(top.At("s"), followLinks: false, token);
            Assert.AreEqual(FileKind.SymbolicLink, link.Kind);
            await engine.RemoveFileAsync(top.At("s"), token);
        }

        await engine.RemoveFileAsync(top.At("b"), token);
        await engine.RemoveFileAsync(top.At("c"), token);
        await engine.RemoveDirectoryAsync(top.At("d"), token);
        await FailsAsync(
            ErrorKind.NotFound,
            () => engine.GetMetadataAsync(top.At("b"), cancellationToken: token));
        Assert.IsEmpty(Directory.GetFileSystemEntries(_base));
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Locks_attributes_and_space()
    {
        CancellationToken token = TestContext.CancellationToken;
        const OpenModes Both = OpenModes.Read | OpenModes.Write;
        const LockModes Share = LockModes.Shared | LockModes.NoWait;
        await using Engine engine = new();
        using CharonFile one = await engine.OpenAsync(_base, Both | OpenModes.Create, token);
        using CharonFile two = await engine.OpenAsync(_base, Both, token);
        await one.LockAsync(ByteRange.All, LockModes.NoWait, token);
        await FailsAsync(ErrorKind.WouldBlock, () => two.LockAsync(ByteRange.All, Share, token));
        await one.UnlockAsync(ByteRange.All, token);
        await two.LockAsync(ByteRange.All, Share, token);

        _ = await OptionalAsync(one.SyncRangeAsync(ByteRange.All, SyncSteps.Write, token));
        _ = await OptionalAsync(one.AdviseAsync(ByteRange.All, Advice.Random, token));
        _ = await OptionalAsync(
            one.AllocateAsync(new ByteRange(0, 4096), Allocation.ReserveKeepSize, token));
        byte[] value = [1, 2, 3];
        const string Name = "user.charon";
        if (await OptionalAsync(one.SetAttributeAsync(Name, value, cancellationToken: token)))
        {
            CollectionAssert.AreEqual(value, await one.GetAttributeAsync(Name, 16, token));
            CollectionAssert.AreEqual(value, await engine.GetAttributeAsync(_base, Name, 16, token));
            await FailsAsync(
                ErrorKind.AlreadyExists,
                () => engine.SetAttributeAsync(_base, Name, value, AttributeMode.Create, token));
        }
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task A_canceled_open_gives_its_place_back()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new(capacity: 1);
        for (int turn = 0; turn < 200; turn++)
        {
            using CancellationTokenSource source = new();
            Task<CharonFile> opening =
                engine.OpenAsync(Path.GetTempPath(), cancellationToken: source.Token);
            if (turn % 2 == 0)
            {
                await Task.Yield();
            }

            await source.CancelAsync();
            try
            {
                (await opening).Dispose();
            }
            catch (OperationCanceledException)
            {
                // The usual end.
            }
        }

        using CharonFile file = await engine.OpenAsync(Path.GetTempPath(), cancellationToken: token);
    }
}
