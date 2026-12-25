namespace Charon;

/// <summary>
/// The ends of a pipe. On Windows reading and writing them needs <see cref="Quirks.PoolMayWait"/>.
/// </summary>
public sealed class CharonPipe : IDisposable
{
    internal CharonPipe(CharonFile reader, CharonFile writer)
    {
        Reader = reader;
        Writer = writer;
    }

    /// <summary>The end that reads what was written.</summary>
    public CharonFile Reader { get; }

    /// <summary>The end to write.</summary>
    public CharonFile Writer { get; }

    /// <summary>Closes both ends, as <see cref="CharonFile.Dispose"/> does.</summary>
    public void Dispose()
    {
        try
        {
            Reader.Dispose();
        }
        finally
        {
            Writer.Dispose();
        }
    }
}
