namespace Charon;

/// <summary>What <see cref="CharonSocket.ReceiveFilesAsync"/> received.</summary>
public sealed class ReceivedFiles : IDisposable
{
    internal ReceivedFiles(byte marker, IReadOnlyList<CharonFile> files)
    {
        Marker = marker;
        Files = files;
    }

    /// <summary>The byte that came with the files.</summary>
    public byte Marker { get; }

    /// <summary>
    /// The open files. <see cref="CharonFile.AsSocket"/> makes a socket of one.
    /// </summary>
    public IReadOnlyList<CharonFile> Files { get; }

    /// <summary>Closes the files, as <see cref="CharonFile.Dispose"/> does.</summary>
    public void Dispose() => Dispose(0);

    /// <summary>A failure does not keep the later files open.</summary>
    private void Dispose(int first)
    {
        if (first == Files.Count)
        {
            return;
        }

        try
        {
            Files[first].Dispose();
        }
        finally
        {
            Dispose(first + 1);
        }
    }
}
