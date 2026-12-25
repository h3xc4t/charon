namespace Charon.Tests;

[TestClass]
public sealed class WordsTests
{
    public required TestContext TestContext { get; init; }

    [TestMethod]
    [Timeout(20_000, CooperativeCancellation = true)]
    public async Task AWakeEndsAWait()
    {
        CancellationToken token = TestContext.CancellationToken;
        await using Engine engine = new(new EngineOptions { Quirks = Quirks.PoolMayWait });
        using Word word = new(7);
        Assert.AreEqual(7u, word.Add(1));
        Assert.AreEqual(8u, word.Value);
        CharonException failure = await Assert.ThrowsExactlyAsync<CharonException>(
            () => engine.WaitWordAsync(word, 7, token));
        Assert.AreEqual(ErrorKind.WouldBlock, failure.Kind);
        Task wait = engine.WaitWordAsync(word, 8, token);

        // The wait begins at some time.
        while (await engine.WakeWordAsync(word, cancellationToken: token) == 0)
        {
        }

        await wait;
        word.Value = 9;
        Assert.AreEqual(9u, word.Value);
    }

    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task OtherSystemsHaveNoNamedPipes()
    {
        await using Engine engine = new();
        CharonException failure = Assert.ThrowsExactly<CharonException>(
            () => engine.CreatePipeServer(@"\\.\pipe\charon-csharp"));
        Assert.AreEqual(ErrorKind.Unsupported, failure.Kind);
    }
}
