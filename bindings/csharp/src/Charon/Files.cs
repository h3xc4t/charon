using System.Text;
using Charon.Interop;

namespace Charon;

/// <summary>A path, which starts at an open directory or at the current one.</summary>
/// <param name="Directory">The open directory, or null.</param>
/// <param name="Path">The path.</param>
public readonly record struct Location(CharonFile? Directory, string Path)
{
    /// <summary>The number of the directory, or 0.</summary>
    internal ulong Number => Directory?.Number ?? 0;

    /// <summary>A path that starts at the current directory if it is relative.</summary>
    public static implicit operator Location(string path) => FromString(path);

    /// <summary>A path that starts at the current directory if it is relative.</summary>
    public static Location FromString(string path) => new(null, path);

    internal byte[] Bytes() => Encoding.UTF8.GetBytes(Path);
}

/// <summary>A part of a file.</summary>
/// <param name="Offset">Where it starts.</param>
/// <param name="Size">Its size, or 0 for up to the end.</param>
public readonly record struct ByteRange(ulong Offset, ulong Size)
{
    /// <summary>The whole file.</summary>
    public static ByteRange All => default;
}

/// <summary>What the system told about a file. What it did not tell is null.</summary>
public sealed record FileMetadata
{
    internal FileMetadata(in Found found)
    {
        uint known = found.Known;
        bool Has(uint field) => (known & field) != 0;
        FileKind kind = (FileKind)found.Kind;
        Kind = Has(1) ? (Enum.IsDefined(kind) ? kind : FileKind.Other) : null;
        Permissions = Has(2) ? (int)found.Permissions : null;
        Size = Has(4) ? found.Size : null;
        Links = Has(8) ? found.Links : null;
        Inode = Has(16) ? found.Inode : null;
        // A file system may tell a time that this type does not have.
        long seconds = Math.Clamp(
            found.ModifiedSeconds,
            DateTimeOffset.MinValue.ToUnixTimeSeconds(),
            DateTimeOffset.MaxValue.ToUnixTimeSeconds());
        Modified = Has(32)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
                .AddTicks(found.ModifiedNanoseconds / TimeSpan.NanosecondsPerTick)
            : null;
    }

    /// <summary>What it is.</summary>
    public FileKind? Kind { get; }

    /// <summary>The permission bits.</summary>
    public int? Permissions { get; }

    /// <summary>The size in bytes.</summary>
    public ulong? Size { get; }

    /// <summary>The number of names.</summary>
    public uint? Links { get; }

    /// <summary>Its number in the file system.</summary>
    public ulong? Inode { get; }

    /// <summary>The last change of the content.</summary>
    public DateTimeOffset? Modified { get; }
}

/// <summary>What a file is.</summary>
public enum FileKind
{
    /// <summary>Something else.</summary>
    Other = 0,

    /// <summary>A regular file.</summary>
    RegularFile = 1,

    /// <summary>A directory.</summary>
    Directory = 2,

    /// <summary>A symbolic link.</summary>
    SymbolicLink = 3,

    /// <summary>A named pipe.</summary>
    Fifo = 4,

    /// <summary>A socket.</summary>
    Socket = 5,

    /// <summary>A device that gives a stream.</summary>
    CharacterDevice = 6,

    /// <summary>A device that has blocks.</summary>
    BlockDevice = 7,
}

/// <summary>Steps of <see cref="CharonFile.SyncRangeAsync"/>.</summary>
[Flags]
public enum SyncSteps
{
    /// <summary>Nothing.</summary>
    None = 0,

    /// <summary>Wait for writes that already run.</summary>
    WaitBefore = 1,

    /// <summary>Start to write what changed.</summary>
    Write = 2,

    /// <summary>Wait for the writes.</summary>
    WaitAfter = 4,
}

/// <summary>How to lock a file.</summary>
[Flags]
public enum LockModes
{
    /// <summary>For one alone, and wait for it.</summary>
    None = 0,

    /// <summary>Others may lock it in this mode too.</summary>
    Shared = 1,

    /// <summary>Fail with <see cref="ErrorKind.WouldBlock"/> if another holds the lock.</summary>
    NoWait = 2,
}

/// <summary>What to do with the space of a range.</summary>
public enum Allocation
{
    /// <summary>Reserve space, and make the file longer if the range ends after it.</summary>
    Reserve = 0,

    /// <summary>Reserve space and keep the file's length.</summary>
    ReserveKeepSize = 1,

    /// <summary>Release the space, which then reads as zeros.</summary>
    PunchHole = 2,

    /// <summary>Make the range read as zeros.</summary>
    Zero = 3,
}

/// <summary>How a range of a file will be used.</summary>
public enum Advice
{
    /// <summary>No particular use.</summary>
    Normal = 0,

    /// <summary>Reads in no order.</summary>
    Random = 1,

    /// <summary>Reads from start to end.</summary>
    Sequential = 2,

    /// <summary>It will be used soon.</summary>
    WillNeed = 3,

    /// <summary>It will not be used soon.</summary>
    DontNeed = 4,

    /// <summary>It will be used once.</summary>
    NoReuse = 5,
}

/// <summary>Whether an extended attribute may or must exist.</summary>
public enum AttributeMode
{
    /// <summary>It may exist.</summary>
    Set = 0,

    /// <summary>It must not exist.</summary>
    Create = 1,

    /// <summary>It must exist.</summary>
    Replace = 2,
}

/// <summary>
/// What a file that was opened with <see cref="OpenModes.Direct"/> needs. The library aligns the
/// memory itself.
/// </summary>
/// <param name="Offset">Divides each offset.</param>
/// <param name="Length">Divides the length of each part.</param>
/// <param name="MaxLength">The most bytes of one operation, or null for no limit.</param>
public sealed record Alignment(long Offset, long Length, long? MaxLength);
