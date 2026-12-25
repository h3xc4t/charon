using System.Text;

namespace Charon.Tests;

/// <summary>The children are shells.</summary>
[TestClass]
[OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
public sealed class ProcessTests
{
    public required TestContext TestContext { get; init; }

    private static void Fails(ErrorKind kind, Action action) =>
        Assert.AreEqual(kind, Assert.ThrowsExactly<CharonException>(action).Kind);

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task ChildGetsItsCommand()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonPipe input = await engine.CreatePipeAsync(token);
        using CharonPipe output = await engine.CreatePipeAsync(token);
        string script = "cat; echo \" $1 $2 $CHARON_TEST $PWD\"; exit 7";
        Child child = await engine.SpawnAsync(
            new Command("/bin/sh", "-c", script, "sh", "", "two words")
            {
                Environment = new Dictionary<string, string>
                {
                    ["CHARON_TEST"] = "a=b",
                    ["PATH"] = "/usr/bin:/bin",
                },
                Directory = "/usr",
                StandardInput = input.Reader,
                StandardOutput = output.Writer,
                StandardError = output.Writer,
            },
            token);
        Assert.AreNotEqual(0, child.Id);
        Assert.AreEqual(5, await input.Writer.WriteAsync("hello"u8.ToArray(), null, token));
        input.Writer.Dispose();
        StringBuilder report = new();
        byte[] buffer = new byte[4096];
        while (await output.Reader.ReadAsync(buffer, null, token) is int length and > 0)
        {
            _ = report.Append(Encoding.UTF8.GetString(buffer, 0, length));
        }

        Assert.AreEqual("hello  two words a=b /usr\n", report.ToString());
        Assert.AreEqual(new ChildExit(7, 0), await child.ObserveAsync(token));
        Assert.AreEqual(new ChildExit(7, 0), await child.WaitAsync(token));
        Fails(ErrorKind.BadDescriptor, child.Kill);
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task ChildCanBeEndedAfterSomeTime()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        using CharonPipe input = await engine.CreatePipeAsync(token);
        Child child = await engine.SpawnAsync(
            new Command("/bin/cat") { StandardInput = input.Reader }, token);
        using CancellationTokenSource limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task<ChildExit> waiting = child.WaitAsync(limit.Token);
        Fails(ErrorKind.Busy, child.Kill);
        await limit.CancelAsync();
        _ = await Assert.ThrowsExactlyAsync<OperationCanceledException>(() => waiting);
        child.Kill();
        Assert.AreEqual(new ChildExit(0, 9), await child.WaitAsync(token));
    }

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task Refusals()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new();
        CharonException missing = await Assert.ThrowsExactlyAsync<CharonException>(
            () => engine.SpawnAsync(new Command("/no such program"), token));
        Assert.AreEqual(ErrorKind.NotFound, missing.Kind);
        Command[] wrong =
        [
            new("/bin/cat", "\0"),
            new("/bin/cat") { Environment = new Dictionary<string, string> { ["a=b"] = "" } },
        ];
        foreach (Command command in wrong)
        {
            _ = await Assert.ThrowsExactlyAsync<ArgumentException>(
                () => engine.SpawnAsync(command, token));
        }

        using CharonPipe input = await engine.CreatePipeAsync(token);
        Child child = await engine.SpawnAsync(
            new Command("/bin/cat") { StandardInput = input.Reader }, token);
        Fails(ErrorKind.InvalidInput, () => child.Send(Signal.None));
        child.Send(Signal.Terminate);
        Assert.AreEqual(new ChildExit(0, 15), await child.WaitAsync(token));
    }
}
