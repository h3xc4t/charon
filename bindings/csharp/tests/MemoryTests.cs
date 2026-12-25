namespace Charon.Tests;

[TestClass]
public sealed class MemoryTests
{
    public required TestContext TestContext { get; init; }

    private static async Task RefusedAsync(Func<Task> action) => Assert.AreEqual(
        ErrorKind.InvalidInput,
        (await Assert.ThrowsExactlyAsync<CharonException>(action).ConfigureAwait(false)).Kind);

    [TestMethod]
    [Timeout(30_000, CooperativeCancellation = true)]
    public async Task GranulesHoldMemoryAndFiles()
    {
        const int size = 65536;
        CancellationToken token = TestContext.CancellationToken;
        byte[] data = "memory"u8.ToArray();
        byte[] buffer = new byte[6];
        await using Engine engine = new(new EngineOptions
        {
            Quirks = Quirks.LazyCommit | Quirks.DecommitMayLoseGranules | Quirks.MapMayLoseGranules,
        });
        Assert.AreEqual(
            ErrorKind.InvalidInput,
            Assert.ThrowsExactly<CharonException>(() => engine.Reserve(3, 1)).Kind);
        GranuleMemory memory = engine.Reserve(size, 2);
        await RefusedAsync(() => memory.WriteAsync(0, data, token));
        await memory.CommitAsync(0, 2, token);
        Assert.AreEqual(6, await memory.WriteAsync(0, data, token));
        await memory.AdviseAsync(0, MemoryAdvice.WillNeed, token);

        string path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            using CharonFile file =
                engine.Open(path, OpenModes.Read | OpenModes.Write | OpenModes.Create);
            Assert.AreEqual(6, await memory.WriteFileAsync(0, 6, file, 0, token));
            Assert.AreEqual(6, await memory.ReadFileAsync(1, file, 0, token));
            Assert.AreEqual(6, await memory.ReadAsync(1, buffer, token));
            CollectionAssert.AreEqual(data, buffer);

            await file.TruncateAsync(size, token);
            GranuleMemory mapped = engine.Reserve(size, 1, files: true);
            await mapped.MapAsync(file, 0, 0, 1, token);
            await RefusedAsync(() => mapped.ReadAsync(0, buffer, token));
            Assert.AreEqual(6, await mapped.WriteFileAsync(0, 6, file, size, token));
            await mapped.UnmapAsync(0, 1, token);
            Array.Clear(buffer);
            Assert.AreEqual(6, await file.ReadAsync(buffer, size, token));
            CollectionAssert.AreEqual(data, buffer);
        }
        finally
        {
            File.Delete(path);
        }

        await memory.DecommitAsync(0, 2, token);
        await RefusedAsync(() => memory.ReadAsync(0, buffer, token));
    }
}
