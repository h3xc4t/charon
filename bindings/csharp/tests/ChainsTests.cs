namespace Charon.Tests;

[TestClass]
public sealed class ChainsTests : IDisposable
{
    private static readonly TimeSpan _hour = TimeSpan.FromHours(1);
    private readonly DirectoryInfo _base = Directory.CreateTempSubdirectory("charon-");

    public required TestContext TestContext { get; init; }

    private string FilePath => Path.Combine(_base.FullName, "file");

    public void Dispose() => _base.Delete(recursive: true);

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task AChainRunsInOrder()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonFile file = await OpenAsync(engine);
        byte[] data = new byte[10];
        (Task<int> first, Task<int> later, Task synced, Task<int> read) = engine.Chain(() => (
            file.WriteAsync("first"u8.ToArray(), 0, token),
            file.WriteAsync("later"u8.ToArray(), 0, token),
            file.SyncAsync(cancellationToken: token),
            file.ReadAsync(data, 0, token)));
        Assert.AreEqual(5, await read);
        CollectionAssert.AreEqual("later"u8.ToArray(), data[..5]);
        Assert.AreEqual(5, await first);
        Assert.AreEqual(5, await later);
        await synced;
    }

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task AFailureEndsTheLaterOperations()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonFile file = await OpenAsync(engine);
        using CharonFile reader = await engine.OpenAsync(FilePath, cancellationToken: token);
        (Task<int> refused, Task<int> later) = engine.Chain(
            () => (reader.WriteAsync(new byte[2], 0, token), file.WriteAsync(new byte[2], 0, token)));
        CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(() => refused);
        Assert.AreNotEqual(ErrorKind.Canceled, failure.Kind);
        await FailsAsync(ErrorKind.Canceled, later);
        Assert.AreEqual(0, new FileInfo(FilePath).Length);
    }

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task ARefusedChainStartsNothing()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonFile file = await OpenAsync(engine);
        Task<int>? write = null;
        Task<int> Write() => write = file.WriteAsync(new byte[2], 0, token);

        CharonException failure = Assert.ThrowsExactly<CharonException>(
            () => engine.Chain(() => (Write(), engine.CreatePipeAsync(token))));
        Assert.AreEqual(ErrorKind.Unsupported, failure.Kind);
        await FailsAsync(ErrorKind.Unsupported, write!);

        failure = Assert.ThrowsExactly<CharonException>(
            () => engine.Chain(() => (Write(), Task.CompletedTask)));
        Assert.AreEqual(ErrorKind.InvalidInput, failure.Kind);
        await FailsAsync(ErrorKind.InvalidInput, write!);

        _ = Assert.ThrowsExactly<NotSupportedException>(() => engine.Chain<(Task, Task)>(() =>
        {
            _ = Write();
            throw new NotSupportedException();
        }));
        await FailsAsync(ErrorKind.Canceled, write!);
        Assert.AreEqual(0, new FileInfo(FilePath).Length);
        Assert.AreEqual(2, await Write());
    }

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task ATokenCancelsAnOperationOfAChain()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonFile file = await OpenAsync(engine);
        foreach (bool early in new[] { false, true })
        {
            using CancellationTokenSource stop = new();
            (Task sleep, Task<int> later) = engine.Chain(() =>
            {
                Task first = engine.SleepAsync(_hour, stop.Token);
                if (early)
                {
                    stop.Cancel();
                }

                return (first, file.WriteAsync(new byte[2], 0, token));
            });
            await stop.CancelAsync();
            _ = await Assert.ThrowsExactlyAsync<OperationCanceledException>(() => sleep);
            await FailsAsync(ErrorKind.Canceled, later);
        }
    }

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task ADeadlineBoundsOneOperation()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        (Task Sleep, Task Deadline) Start() => engine.Chain(() => (
            engine.SleepAsync(_hour, token),
            engine.DeadlineAsync(TimeSpan.FromMilliseconds(5), token)));

        if (!engine.Supports("LinkTimeout"))
        {
            CharonException failure = Assert.ThrowsExactly<CharonException>(() => Start());
            Assert.AreEqual(ErrorKind.Unsupported, failure.Kind);
            return;
        }

        (Task sleep, Task deadline) = Start();
        await deadline;
        await FailsAsync(ErrorKind.Canceled, sleep);
    }

    private static async Task FailsAsync(ErrorKind kind, Task task)
    {
        CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(() => task);
        Assert.AreEqual(kind, failure.Kind);
    }

    private Task<CharonFile> OpenAsync(Engine engine) => engine.OpenAsync(
        FilePath, OpenModes.Read | OpenModes.Write | OpenModes.Create,
        cancellationToken: TestContext.CancellationToken);
}
