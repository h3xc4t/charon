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
