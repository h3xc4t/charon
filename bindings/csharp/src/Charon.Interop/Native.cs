using System.Reflection;
using System.Runtime.InteropServices;

// The library lies next to this assembly, where only its installer can write.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
[assembly: AssemblyDescription("The calls into the C API of charon. Not for users.")]

namespace Charon.Interop;

/// <summary>The structure <c>charon_error</c>. Kind 0 is success.</summary>
[StructLayout(LayoutKind.Sequential)]
internal readonly struct Status
{
    public readonly uint Kind;
    public readonly int OSCode;
}

[StructLayout(LayoutKind.Sequential)]
internal struct Config
{
    public uint Size;
    public uint Capacity;
    public uint Workers;
    public uint Flags;
}

/// <summary>The structure <c>charon_completion</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal readonly struct Completion
{
    public readonly ulong Operation;
    public readonly ulong Tag;
    public readonly ulong Value;
    public readonly ulong Second;
    public readonly nint Data;
    public readonly nuint DataLength;
    public readonly nint Buffer;
    public readonly uint Outcome;
    public readonly uint Effect;
    public readonly uint Transferred;
    public readonly uint Lost;
    public readonly Status Error;
}

/// <summary>
/// An engine of the library. Each call holds a reference, so that the release waits for it.
/// </summary>
internal sealed class EngineHandle() : SafeHandle(nint.Zero, ownsHandle: true)
{
    public override bool IsInvalid => handle == nint.Zero;

    protected override bool ReleaseHandle()
    {
        Native.EngineFree(ref handle);
        return true;
    }
}

/// <summary>The functions of <c>charon.h</c>.</summary>
internal static partial class Native
{
    public const uint AbiVersion = 2;
    public const ulong Forever = ulong.MaxValue;
    public const ulong CurrentPosition = ulong.MaxValue;
    public const uint Completed = 1;
    public const uint Canceled = 2;

    private const string Library = "charon_c";

    [LibraryImport(Library, EntryPoint = "charon_abi_version")]
    internal static partial uint LibraryAbiVersion();

    [LibraryImport(Library, EntryPoint = "charon_engine_new")]
    internal static partial Status EngineNew(in Config config, out EngineHandle engine);

    [LibraryImport(Library, EntryPoint = "charon_engine_shutdown")]
    internal static partial Status EngineShutdown(EngineHandle engine);

    [LibraryImport(Library, EntryPoint = "charon_engine_free")]
    internal static partial void EngineFree(ref nint engine);

    [LibraryImport(Library, EntryPoint = "charon_engine_supports")]
    internal static partial Status EngineSupports(
        EngineHandle engine, ReadOnlySpan<byte> name, nuint length, out byte yes);

    [LibraryImport(Library, EntryPoint = "charon_file_open")]
    internal static partial Status FileOpen(
        EngineHandle engine, ReadOnlySpan<byte> path, nuint length, uint flags, out ulong file);

    [LibraryImport(Library, EntryPoint = "charon_file_close")]
    internal static partial Status FileClose(EngineHandle engine, ulong file);

    [LibraryImport(Library, EntryPoint = "charon_read")]
    internal static partial Status Read(
        EngineHandle engine, ulong file, ulong offset, nuint length, ulong tag, out ulong operation);

    /// <summary>The library copies the data before this returns.</summary>
    [LibraryImport(Library, EntryPoint = "charon_write")]
    internal static partial Status Write(
        EngineHandle engine,
        ulong file,
        ulong offset,
        ReadOnlySpan<byte> data,
        nuint length,
        ulong tag,
        out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_sleep")]
    internal static partial Status Sleep(
        EngineHandle engine, ulong nanoseconds, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_cancel")]
    internal static partial Status Cancel(EngineHandle engine, ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_wait")]
    internal static partial Status Wait(EngineHandle engine, ulong limit, out Completion completion);

    [LibraryImport(Library, EntryPoint = "charon_completion_free")]
    internal static partial void CompletionFree(ref Completion completion);

    /// <summary>A copy of the bytes that were read.</summary>
    internal static byte[] Data(in Completion completion)
    {
        if (completion.DataLength == 0)
        {
            return [];
        }

        byte[] data = new byte[checked((int)completion.DataLength)];
        Marshal.Copy(completion.Data, data, 0, data.Length);
        return data;
    }
}
