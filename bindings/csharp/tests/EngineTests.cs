using System.Text;
using System.Text.RegularExpressions;

[assembly: Parallelize(Scope = ExecutionScope.MethodLevel)]

namespace Charon.Tests;

[TestClass]
public sealed partial class EngineTests
{
    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    public required TestContext TestContext { get; init; }

    private static async Task<CharonException> FailsAsync(ErrorKind kind, Func<Task> action)
    {
        CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(action);
        Assert.AreEqual(kind, failure.Kind);
        return failure;
    }

    private static CharonException Fails(ErrorKind kind, Action action)
    {
        CharonException failure = Assert.ThrowsExactly<CharonException>(action);
        Assert.AreEqual(kind, failure.Kind);
        return failure;
    }

    [TestMethod]
    public async Task Settings()
    {
        EngineOptions options = new()
        {
            Quirks = Quirks.DnsMayBlock | Quirks.PoolMayWait,
            Backends =
                Backends.LinuxEpoll
                | Backends.DarwinKqueue
                | Backends.BsdKqueue
                | Backends.WinIocp,
            RingEntries = 8,
            ElasticWorkers = 2,
            ElasticIdle = TimeSpan.FromTicks(1),
        };
        await using Engine engine = new(options);
        // Only the workers and io_uring can open a file.
        _ = await FailsAsync(
            ErrorKind.Unsupported,
            () => engine.OpenAsync(".", cancellationToken: TestContext.CancellationToken));
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new Engine(options with { ElasticIdle = -Hour }).Dispose());
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Files()
    {
        CancellationToken token = TestContext.CancellationToken;
        string path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        await using Engine engine = new();
        Assert.IsTrue(engine.Supports("Read"));
        _ = Fails(ErrorKind.NotFound, () => engine.Supports("read"));
        CharonException missing = Fails(ErrorKind.NotFound, () => engine.Open(path));
        Assert.AreNotEqual(0, missing.OSCode);
        try
        {
            const OpenModes Modes =
                OpenModes.Read | OpenModes.Write | OpenModes.Create | OpenModes.Exclusive;
            using CharonFile file = engine.Open(path, Modes);
            byte[] input = Encoding.UTF8.GetBytes("carried across");
            Task<int> written = file.WriteAsync(input, 0, token);
            // The library has copied it.
            Array.Clear(input);
            Assert.AreEqual(14, await written);
            byte[] buffer = new byte[100];
            int length = await file.ReadAsync(buffer, 8, token);
            Assert.AreEqual("across", Encoding.UTF8.GetString(buffer, 0, length));
            Assert.AreEqual(0, await file.ReadAsync(buffer, 1000, token));
            Assert.AreEqual(0, await file.WriteAsync(ReadOnlyMemory<byte>.Empty, 0, token));
            _ = await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(
                () => file.ReadAsync(buffer, -1, token));
            file.Dispose();
            _ = await FailsAsync(
                ErrorKind.BadDescriptor, () => file.ReadAsync(buffer, 0, token));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task A_token_races_with_the_end()
    {
        await using Engine engine = new(capacity: 1);
        for (int turn = 0; turn < 200; turn++)
        {
            using CancellationTokenSource source = new();
            Task sleeping = engine.SleepAsync(TimeSpan.FromMicroseconds(turn), source.Token);
            await source.CancelAsync();
            await sleeping.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Assert.IsFalse(sleeping.IsFaulted);
            // Its place is free again.
            await engine.SleepAsync(TimeSpan.Zero, TestContext.CancellationToken);
        }
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task A_token_cancels_the_operation()
    {
        await using Engine engine = new(capacity: 1);
        for (int turn = 0; turn < 200; turn++)
        {
            using CancellationTokenSource source = new();
            Task sleeping = engine.SleepAsync(Hour, source.Token);
            if (turn % 2 == 0)
            {
                await Task.Yield();
            }

            await source.CancelAsync();
            OperationCanceledException canceled =
                await Assert.ThrowsAsync<OperationCanceledException>(() => sleeping);
            Assert.AreEqual(source.Token, canceled.CancellationToken);
            CharonException failure = Assert.IsInstanceOfType<CharonException>(canceled.InnerException);
            Assert.AreEqual(Effect.None, failure.Effect);
            Assert.IsTrue(sleeping.IsCanceled);
            // Its place is free again.
            await engine.SleepAsync(TimeSpan.Zero, TestContext.CancellationToken);
        }
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Limits()
    {
        await using Engine engine = new(capacity: 1);
        using CancellationTokenSource source = new();
        Task longest = engine.SleepAsync(TimeSpan.MaxValue, source.Token);
        CancellationToken token = TestContext.CancellationToken;
        _ = await FailsAsync(ErrorKind.Busy, () => engine.SleepAsync(TimeSpan.Zero, token));
        Assert.IsFalse(longest.IsCompleted);
        await source.CancelAsync();
        _ = await Assert.ThrowsAsync<OperationCanceledException>(() => longest);
        _ = await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(
            () => engine.SleepAsync(-Hour, token));
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new Engine(capacity: 0).Dispose());
        _ = Fails(ErrorKind.InvalidInput, () => new Engine(capacity: int.MaxValue).Dispose());
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Dispose_ends_what_runs()
    {
        CancellationToken token = TestContext.CancellationToken;
        Engine engine = new();
        CharonFile file = engine.Open(Environment.ProcessPath!);
        Task sleeping = engine.SleepAsync(Timeout.InfiniteTimeSpan, token);
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(engine.Dispose, token)));
        _ = await FailsAsync(ErrorKind.Canceled, () => sleeping);
        _ = await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
            () => engine.SleepAsync(TimeSpan.Zero, token));
        _ = Assert.ThrowsExactly<ObjectDisposedException>(() => engine.Supports("Read"));
        file.Dispose();
        await engine.DisposeAsync();
    }

    [TestMethod]
    [Timeout(60_000, CooperativeCancellation = true)]
    public async Task Dispose_races_with_tokens_and_calls()
    {
        for (int turn = 0; turn < 100; turn++)
        {
            Engine engine = new();
            using CancellationTokenSource source = new();
            Task[] callers =
                [.. Enumerable.Range(0, 8).Select(_ => SleepUntilTheEndAsync(engine, source.Token))];
            await Task.Yield();
            Task cancel = Task.Run(source.Cancel, TestContext.CancellationToken);
            await engine.DisposeAsync();
            await cancel;
            await Task.WhenAll(callers);
        }
    }

    private static async Task SleepUntilTheEndAsync(Engine engine, CancellationToken token)
    {
        await Task.Yield();
        try
        {
            while (true)
            {
                await engine.SleepAsync(TimeSpan.FromMicroseconds(10), token);
            }
        }
        catch (Exception end) when (
            end is OperationCanceledException or ObjectDisposedException
                or CharonException { Kind: ErrorKind.Canceled or ErrorKind.Closed })
        {
            // One of the two came first.
        }
    }

    [TestMethod]
    public void Every_kind_of_the_header_has_a_name()
    {
        string? directory = AppContext.BaseDirectory;
        while (directory is not null && Path.GetFileName(directory) != "bindings")
        {
            directory = Path.GetDirectoryName(directory);
        }

        Assert.IsNotNull(directory);
        string header = File.ReadAllText(Path.Combine(directory, "c", "include", "charon.h"));
        int[] numbers = [.. Kinds().Matches(header).Select(row => int.Parse(
            row.Groups[1].ValueSpan, System.Globalization.CultureInfo.InvariantCulture))];
        CollectionAssert.AreEquivalent(
            Enum.GetValues<ErrorKind>().Select(kind => (int)kind).ToArray(), numbers);
    }

    [GeneratedRegex(@"#define CHARON_ERROR_\w+ (\d+)")]
    private static partial Regex Kinds();
}
