namespace Charon.Tests;

[TestClass]
public sealed class DevicesTests
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

    public required TestContext TestContext { get; init; }

    [TestCleanup]
    public void Remove()
    {
        File.Delete(_path);
    }

    private CharonFile Open(Engine engine)
    {
        return engine.Open(_path, OpenModes.Read | OpenModes.Write | OpenModes.Create);
    }

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task AChangeEndsAWatch()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonFile file = Open(engine);
        Task<FileChanges> watch = file.WatchAsync(FileChanges.Write | FileChanges.Delete, token);
        if (!engine.Supports("WatchVnode"))
        {
            CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(() => watch);
            Assert.AreEqual(ErrorKind.Unsupported, failure.Kind);
            return;
        }

        _ = await file.WriteAsync("new"u8.ToArray(), 0, token);
        Assert.AreEqual(FileChanges.Write, await watch);
    }

    /// <summary>The library is built without <c>charon_hazmat</c>.</summary>
    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task CommandsRunByNumber()
    {
        const int GetFlags = 3;
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonFile file = Open(engine);
        List<(ErrorKind Kind, Func<Task> Start)> wrong =
        [
            (ErrorKind.Unsupported, () => file.UnsafeIoctlAsync(0, default, token)),
            (ErrorKind.Unsupported, () => file.UnsafeIoctlAsync(0, RawArgument.Number(1), token)),
            (ErrorKind.Unsupported, () => file.UnsafeIoctlAsync(0, RawArgument.Read("new"u8), token)),
            (ErrorKind.Unsupported, () => file.UnsafeIoctlAsync(0, RawArgument.Write(4), token)),
            (ErrorKind.Unsupported, () => file.UnsafeIoctlAsync(0, RawArgument.ReadWrite("new"u8), token)),
            (ErrorKind.Unsupported, () => file.UnsafeUringCommandAsync(0, new byte[16], new byte[1], token)),
            (ErrorKind.InvalidInput, () => file.UnsafeUringCommandAsync(0, new byte[1], default, token)),
        ];
        if (OperatingSystem.IsWindows())
        {
            wrong.Add((ErrorKind.Unsupported, () => file.FcntlAsync(GetFlags, null, token)));
        }
        else
        {
            int flags = await file.FcntlAsync(GetFlags, null, token);
            Assert.AreEqual(2, flags & 3);
            RawResult again = await file.UnsafeFcntlAsync(GetFlags, default, token);
            Assert.AreEqual(flags, again.Value);
            Assert.IsTrue(again.Memory.IsEmpty);
            wrong.Add((ErrorKind.InvalidInput, () => file.FcntlAsync(GetFlags, 1, token)));
        }

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            // F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
            (int getLock, int place, byte shared) =
                OperatingSystem.IsLinux() ? (5, 0, (byte)0) : (7, 20, (byte)1);
            byte[] flock = new byte[32];
            flock[place] = shared;
            RawResult unlocked =
                await file.UnsafeFcntlAsync(getLock, RawArgument.ReadWrite(flock), token);
            Assert.AreEqual(flock.Length, unlocked.Memory.Length);
            Assert.AreEqual(2, unlocked.Memory.Span[place]);
        }

        foreach ((ErrorKind kind, Func<Task> start) in wrong)
        {
            CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(start);
            Assert.AreEqual(kind, failure.Kind);
        }
    }

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task AFileIsNoDevice()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonFile file = Open(engine);
        Func<Task>[] wrong =
        [
            () => file.ConfigureSerialAsync(new SerialSettings(9600), token),
            () => file.DiscardSerialAsync(SerialQueues.Received | SerialQueues.Unsent, token),
            () => file.SetExclusiveAsync(true, token),
            () => file.DrainSerialAsync(token),
            () => file.WaitSerialAsync(LineEvents.Cts, token),
            () => file.WaitFenceAsync(token),
            () => file.GetI2cFunctionsAsync(token),
            () => file.SelectI2cAsync(8, token),
            () => file.TransferSmbusAsync(SmbusTransfer.ReadByte, 1, 0, token),
        ];
        foreach (Func<Task> action in wrong)
        {
            _ = await Assert.ThrowsExactlyAsync<CharonException>(action);
        }

        Func<Task>[] invalid =
        [
            () => file.ConfigureSerialAsync(new SerialSettings(9600, DataBits: 4), token),
            () => file.SelectI2cAsync(128, token),
            () => file.TransferSmbusAsync(SmbusTransfer.SendByte, 0, 256, token),
            () => file.TransferSmbusAsync(SmbusTransfer.ReadWord, 1, 1, token),
        ];
        foreach (Func<Task> action in invalid)
        {
            CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(action);
            Assert.AreEqual(ErrorKind.InvalidInput, failure.Kind);
        }
    }

    [TestMethod]
    [OSCondition(OperatingSystems.Linux)]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task ATerminalIsConfigured()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new(new EngineOptions { Quirks = Quirks.PoolMayWait });
        using CharonFile file = engine.Open("/dev/ptmx", OpenModes.Read | OpenModes.Write);
        await file.ConfigureSerialAsync(
            new SerialSettings(19200, StopBits: 2, Flow: SerialFlow.Software), token);
        await file.DiscardSerialAsync(SerialQueues.Received | SerialQueues.Unsent, token);
        await file.SetExclusiveAsync(true, token);
        await file.SetExclusiveAsync(false, token);
        await file.DrainSerialAsync(token);
    }
}
