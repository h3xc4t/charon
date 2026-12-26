using System.Buffers;
using System.Reflection;
using System.Runtime.CompilerServices;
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
    public uint Quirks;
    public uint Backends;
    public uint RingEntries;
    public uint ElasticWorkers;
    public uint ElasticIdleMs;
    public uint ReleaseGraceMs;
    public uint StreamBuffers;
    public uint StreamBufferSize;
}

/// <summary>The structure <c>charon_part</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal readonly record struct Part(nint Data, nuint Length);

/// <summary>The structure <c>charon_socket_option</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal readonly record struct RawSocketOption(uint Option, ulong Value, nint Bytes, nuint Length);

/// <summary>The structure <c>charon_command</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct RawCommand
{
    public Part Program;
    public Part Arguments;
    public Part Environment;
    public Part Directory;
    public ulong Input;
    public ulong Output;
    public ulong Error;
    public uint Flags;
}

/// <summary>The structure <c>charon_serial</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal readonly record struct RawSerial(
    uint Baud, uint DataBits, uint Parity, uint StopBits, uint Flow);

/// <summary>The structure <c>charon_input</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct RawInput
{
    public uint Algorithm;
    public uint KeyFormat;
    public ulong Number;
    public Part Data;
    public Part Key;
    public Part Nonce;
    public Part Associated;
    public Part Info;
    public Part Signature;
}

/// <summary>What <see cref="RawInput"/> points to.</summary>
internal readonly record struct Input
{
    public uint Algorithm { get; init; }
    public bool Der { get; init; }
    public ulong Number { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }
    public ReadOnlyMemory<byte> Key { get; init; }
    public ReadOnlyMemory<byte> Nonce { get; init; }
    public ReadOnlyMemory<byte> Associated { get; init; }
    public ReadOnlyMemory<byte> Info { get; init; }
    public ReadOnlyMemory<byte> Signature { get; init; }
}

/// <summary>A function of the library that computes.</summary>
internal delegate Status ComputeFunction(
    EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

/// <summary>The structure <c>charon_alignment</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal readonly record struct RawAlignment(ulong Offset, ulong Length, ulong MaxLength);

/// <summary>The bytes of an address.</summary>
[InlineArray(Size)]
internal struct AddressBytes
{
    public const int Size = 108;
    private byte _first;
}

/// <summary>The structure <c>charon_address</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct RawAddress
{
    public uint Family;
    public uint Port;
    public uint Number;
    public uint Flow;
    public uint Length;
    public AddressBytes Bytes;
}

/// <summary>The structure <c>charon_datagram</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct RawDatagram
{
    public ulong Timestamp;
    public uint Known;
    public uint HopLimit;
    public uint TrafficClass;
    public uint SegmentSize;
    public uint NetworkInterface;
    public uint TransmitId;
    public uint TransmitStage;
    public RawAddress Destination;
}

/// <summary>The structure <c>charon_send_details</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct RawSendDetails
{
    public ulong TransmitTime;
    public uint Flags;
    public uint SegmentSize;
    public uint NetworkInterface;
    public RawAddress Source;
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
    public readonly uint Carries;
    public readonly uint More;
}

/// <summary>The structure <c>charon_metadata</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal readonly struct Found
{
    public readonly uint Known;
    public readonly uint Kind;
    public readonly uint Permissions;
    public readonly uint Links;
    public readonly ulong Size;
    public readonly ulong Inode;
    public readonly long ModifiedSeconds;
    public readonly uint ModifiedNanoseconds;
    public readonly uint Reserved;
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

/// <summary>A word of the library.</summary>
internal sealed class WordHandle() : SafeHandle(nint.Zero, ownsHandle: true)
{
    public override bool IsInvalid => handle == nint.Zero;

    protected override bool ReleaseHandle()
    {
        Native.WordFree(ref handle);
        return true;
    }
}

/// <summary>The functions of <c>charon.h</c>.</summary>
internal static partial class Native
{
    public const uint AbiVersion = 3;
    public const ulong Forever = ulong.MaxValue;
    public const ulong CurrentPosition = ulong.MaxValue;
    public const uint Completed = 1;
    public const uint Canceled = 2;
    private const uint CarriesFile = 2;
    private const uint CarriesPipe = 3;
    private const uint CarriesParts = 5;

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

    [LibraryImport(Library, EntryPoint = "charon_word_new")]
    internal static partial Status WordNew(uint value, out WordHandle word);

    [LibraryImport(Library, EntryPoint = "charon_word_free")]
    internal static partial void WordFree(ref nint word);

    [LibraryImport(Library, EntryPoint = "charon_word_load")]
    internal static partial Status WordLoad(WordHandle word, out uint value);

    [LibraryImport(Library, EntryPoint = "charon_word_store")]
    internal static partial Status WordStore(WordHandle word, uint value);

    [LibraryImport(Library, EntryPoint = "charon_word_add")]
    internal static partial Status WordAdd(WordHandle word, uint number, out uint before);

    [LibraryImport(Library, EntryPoint = "charon_word_wait")]
    internal static partial Status WordWait(
        EngineHandle engine, WordHandle word, uint expected, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_word_wake")]
    internal static partial Status WordWake(
        EngineHandle engine, WordHandle word, uint most, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_pipe_server")]
    internal static partial Status PipeServer(
        EngineHandle engine, ReadOnlySpan<byte> name, nuint length, uint flags, out ulong file);

    [LibraryImport(Library, EntryPoint = "charon_pipe_connect")]
    internal static partial Status PipeConnect(
        EngineHandle engine, ulong file, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_pipe_disconnect")]
    internal static partial Status PipeDisconnect(
        EngineHandle engine, ulong file, ulong tag, out ulong operation);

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

    [LibraryImport(Library, EntryPoint = "charon_open")]
    internal static partial Status Open(
        EngineHandle engine, ulong directory, ReadOnlySpan<byte> path, nuint length, uint flags, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_close")]
    internal static partial Status Close(
        EngineHandle engine, ulong file, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_stat")]
    internal static partial Status Stat(
        EngineHandle engine, ulong directory, ReadOnlySpan<byte> path, nuint length, uint flags, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_sync")]
    internal static partial Status Sync(
        EngineHandle engine, ulong file, uint dataOnly, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_read_vectored")]
    internal static partial Status ReadVectored(
        EngineHandle engine, ulong file, ulong offset, ReadOnlySpan<nuint> lengths, nuint count,
        ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_write_vectored")]
    private static partial Status WriteVectored(
        EngineHandle engine, ulong file, ulong offset, ReadOnlySpan<Part> parts, nuint count,
        ulong tag, out ulong operation);

    /// <summary>The library copies the data before this returns.</summary>
    internal static unsafe Status WriteVectored(
        EngineHandle engine, ulong file, ulong offset, ReadOnlySpan<ReadOnlyMemory<byte>> data,
        ulong tag, out ulong operation)
    {
        MemoryHandle[] pins = new MemoryHandle[data.Length];
        Part[] parts = new Part[data.Length];
        try
        {
            for (int index = 0; index < data.Length; index++)
            {
                pins[index] = data[index].Pin();
                parts[index] = new Part((nint)pins[index].Pointer, (nuint)data[index].Length);
            }

            return WriteVectored(
                engine, file, offset, parts, (nuint)parts.Length, tag, out operation);
        }
        finally
        {
            foreach (MemoryHandle pin in pins)
            {
                pin.Dispose();
            }
        }
    }

    [LibraryImport(Library, EntryPoint = "charon_copy_range")]
    internal static partial Status CopyRange(
        EngineHandle engine, ulong from, ulong fromOffset, ulong to, ulong toOffset, uint length,
        ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_splice")]
    internal static partial Status Splice(
        EngineHandle engine, ulong from, ulong fromOffset, ulong to, ulong toOffset, uint length,
        ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_transfer")]
    internal static partial Status Transfer(
        EngineHandle engine, ulong from, ulong fromOffset, ulong to, ulong toOffset, uint length,
        ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_tee")]
    internal static partial Status Tee(
        EngineHandle engine, ulong from, ulong to, uint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_pipe")]
    internal static partial Status Pipe(EngineHandle engine, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_spawn")]
    private static partial Status Spawn(
        EngineHandle engine, in RawCommand command, ulong tag, out ulong operation);

    /// <summary>
    /// Starts a program with the files and flags of <paramref name="command"/>. The library copies
    /// the texts before this returns.
    /// </summary>
    internal static unsafe Status Spawn(
        EngineHandle engine, RawCommand command, byte[] program, byte[] arguments,
        byte[] environment, byte[] directory, ulong tag, out ulong operation)
    {
        fixed (byte* first = program, second = arguments, third = environment, fourth = directory)
        {
            command.Program = new Part((nint)first, (nuint)program.Length);
            command.Arguments = new Part((nint)second, (nuint)arguments.Length);
            command.Environment = new Part((nint)third, (nuint)environment.Length);
            command.Directory = new Part((nint)fourth, (nuint)directory.Length);
            return Spawn(engine, command, tag, out operation);
        }
    }

    [LibraryImport(Library, EntryPoint = "charon_wait_child")]
    internal static partial Status WaitChild(
        EngineHandle engine, ulong child, uint flags, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_child_signal")]
    internal static partial Status SignalChild(EngineHandle engine, ulong child, uint signal);

    [LibraryImport(Library, EntryPoint = "charon_encrypt")]
    internal static partial Status Encrypt(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_decrypt")]
    internal static partial Status Decrypt(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_hash")]
    internal static partial Status Hash(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_mac")]
    internal static partial Status Mac(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_derive_key")]
    internal static partial Status DeriveKey(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_sign")]
    internal static partial Status Sign(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_verify")]
    internal static partial Status Verify(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_exchange_key")]
    internal static partial Status ExchangeKey(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_seal")]
    internal static partial Status Seal(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_unseal")]
    internal static partial Status Unseal(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_compress")]
    internal static partial Status Compress(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_decompress")]
    internal static partial Status Decompress(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_checksum")]
    internal static partial Status Checksum(
        EngineHandle engine, in RawInput input, ulong tag, out ulong operation);

    /// <summary>Starts a computation. The library copies the input before this returns.</summary>
    internal static unsafe Status Compute(
        ComputeFunction function, EngineHandle engine, in Input input, ulong tag, out ulong operation)
    {
        fixed (byte* data = input.Data.Span, key = input.Key.Span, nonce = input.Nonce.Span,
            associated = input.Associated.Span, info = input.Info.Span,
            signature = input.Signature.Span)
        {
            RawInput raw = new()
            {
                Algorithm = input.Algorithm,
                KeyFormat = input.Der ? 1u : 0u,
                Number = input.Number,
                Data = new Part((nint)data, (nuint)input.Data.Length),
                Key = new Part((nint)key, (nuint)input.Key.Length),
                Nonce = new Part((nint)nonce, (nuint)input.Nonce.Length),
                Associated = new Part((nint)associated, (nuint)input.Associated.Length),
                Info = new Part((nint)info, (nuint)input.Info.Length),
                Signature = new Part((nint)signature, (nuint)input.Signature.Length),
            };
            return function(engine, raw, tag, out operation);
        }
    }

    [LibraryImport(Library, EntryPoint = "charon_reserve")]
    internal static partial Status Reserve(
        EngineHandle engine, nuint granule, uint count, uint kind, out ulong reservation);

    [LibraryImport(Library, EntryPoint = "charon_commit")]
    internal static partial Status Commit(
        EngineHandle engine, ulong memory, uint first, uint count, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_decommit")]
    internal static partial Status Decommit(
        EngineHandle engine, ulong memory, uint first, uint count, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_map")]
    internal static partial Status Map(
        EngineHandle engine,
        ulong memory,
        uint first,
        uint count,
        ulong file,
        ulong offset,
        ulong tag,
        out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_unmap")]
    internal static partial Status Unmap(
        EngineHandle engine, ulong memory, uint first, uint count, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_advise_memory")]
    internal static partial Status AdviseMemory(
        EngineHandle engine, ulong memory, uint granule, uint advice, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_write_memory")]
    internal static partial Status WriteMemory(
        EngineHandle engine,
        ulong memory,
        uint granule,
        ReadOnlySpan<byte> data,
        nuint length,
        ulong tag,
        out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_read_memory")]
    internal static partial Status ReadMemory(
        EngineHandle engine, ulong memory, uint granule, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_read_to_memory")]
    internal static partial Status ReadToMemory(
        EngineHandle engine,
        ulong file,
        ulong offset,
        ulong memory,
        uint granule,
        ulong tag,
        out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_write_from_memory")]
    internal static partial Status WriteFromMemory(
        EngineHandle engine,
        ulong file,
        ulong offset,
        ulong memory,
        uint granule,
        nuint length,
        ulong tag,
        out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_child_release")]
    internal static partial Status ReleaseChild(EngineHandle engine, ulong child);

    [LibraryImport(Library, EntryPoint = "charon_resolve")]
    internal static partial Status Resolve(
        EngineHandle engine, ReadOnlySpan<byte> host, nuint length, uint port, uint family, ulong tag, out ulong operation);

    /// <summary>
    /// The library copies the data before this returns. The address is one, or null for the peer.
    /// </summary>
    [LibraryImport(Library, EntryPoint = "charon_send_to")]
    internal static partial Status SendTo(
        EngineHandle engine, ulong socket, ReadOnlySpan<byte> data, nuint length,
        ReadOnlySpan<RawAddress> address, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_send_zero_copy")]
    internal static partial Status SendZeroCopy(
        EngineHandle engine, ulong socket, ReadOnlySpan<byte> data, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_send_to_zero_copy")]
    internal static partial Status SendToZeroCopy(
        EngineHandle engine, ulong socket, ReadOnlySpan<byte> data, nuint length,
        ReadOnlySpan<RawAddress> address, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_send_message")]
    internal static partial Status SendMessage(
        EngineHandle engine, ulong socket, ReadOnlySpan<byte> data, nuint length,
        ReadOnlySpan<RawAddress> address, in RawSendDetails details, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_receive_transmit_report")]
    internal static partial Status ReceiveTransmitReport(
        EngineHandle engine, ulong socket, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_completion_datagram")]
    internal static partial Status CompletionDatagram(
        in Completion completion, out RawDatagram datagram);

    [LibraryImport(Library, EntryPoint = "charon_receive_from")]
    internal static partial Status ReceiveFrom(
        EngineHandle engine, ulong socket, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_send_files")]
    internal static partial Status SendFiles(
        EngineHandle engine, ulong socket, byte marker, ReadOnlySpan<ulong> files, nuint count,
        ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_receive_files")]
    internal static partial Status ReceiveFiles(
        EngineHandle engine, ulong socket, nuint most, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_completion_file")]
    private static partial Status CompletionFile(
        in Completion completion, nuint index, out ulong file);

    [LibraryImport(Library, EntryPoint = "charon_set_option")]
    internal static partial Status SetOption(
        EngineHandle engine, ulong socket, uint option, ulong value, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_set_option_name")]
    internal static partial Status SetOptionName(
        EngineHandle engine, ulong socket, uint option, ReadOnlySpan<byte> name, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_completion_address")]
    private static partial Status CompletionAddress(
        in Completion completion, nuint index, out RawAddress address);

    [LibraryImport(Library, EntryPoint = "charon_direct_alignment")]
    internal static partial Status DirectAlignment(
        EngineHandle engine, ulong file, out RawAlignment alignment);

    [LibraryImport(Library, EntryPoint = "charon_completion_part")]
    private static partial nint CompletionPart(
        in Completion completion, nuint index, out nuint length);

    [LibraryImport(Library, EntryPoint = "charon_sync_range")]
    internal static partial Status SyncRange(
        EngineHandle engine, ulong file, ulong offset, ulong size, uint steps, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_allocate")]
    internal static partial Status Allocate(
        EngineHandle engine, ulong file, ulong offset, ulong size, uint mode, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_truncate")]
    internal static partial Status Truncate(
        EngineHandle engine, ulong file, ulong size, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_advise")]
    internal static partial Status Advise(
        EngineHandle engine, ulong file, ulong offset, ulong size, uint advice, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_create_directory")]
    internal static partial Status CreateDirectory(
        EngineHandle engine, ulong directory, ReadOnlySpan<byte> path, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_remove_file")]
    internal static partial Status RemoveFile(
        EngineHandle engine, ulong directory, ReadOnlySpan<byte> path, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_remove_directory")]
    internal static partial Status RemoveDirectory(
        EngineHandle engine, ulong directory, ReadOnlySpan<byte> path, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_rename")]
    internal static partial Status Rename(
        EngineHandle engine, ulong fromDirectory, ReadOnlySpan<byte> from, nuint fromLength,
        ulong toDirectory, ReadOnlySpan<byte> to, nuint toLength, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_symlink")]
    internal static partial Status Symlink(
        EngineHandle engine, ReadOnlySpan<byte> target, nuint targetLength,
        ulong directory, ReadOnlySpan<byte> path, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_link")]
    internal static partial Status Link(
        EngineHandle engine, ulong fromDirectory, ReadOnlySpan<byte> from, nuint fromLength,
        ulong toDirectory, ReadOnlySpan<byte> to, nuint toLength,
        uint flags, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_get_attribute")]
    internal static partial Status GetAttribute(
        EngineHandle engine, ulong file, ReadOnlySpan<byte> path, nuint length,
        ReadOnlySpan<byte> name, nuint nameLength, nuint size, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_set_attribute")]
    internal static partial Status SetAttribute(
        EngineHandle engine, ulong file, ReadOnlySpan<byte> path, nuint length,
        ReadOnlySpan<byte> name, nuint nameLength,
        ReadOnlySpan<byte> value, nuint valueLength, uint mode, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_lock")]
    internal static partial Status Lock(
        EngineHandle engine, ulong file, ulong offset, ulong size, uint flags, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_unlock")]
    internal static partial Status Unlock(
        EngineHandle engine, ulong file, ulong offset, ulong size, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_completion_metadata")]
    internal static partial Status CompletionMetadata(in Completion completion, out Found found);

    [LibraryImport(Library, EntryPoint = "charon_socket")]
    internal static partial Status Socket(
        EngineHandle engine, uint family, uint kind, uint options, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_socket_with_options")]
    private static partial Status SocketWithOptions(
        EngineHandle engine, uint family, uint kind, uint flags, ReadOnlySpan<RawSocketOption> options,
        nuint count, ulong tag, out ulong operation);

    /// <summary>The library copies the options before this returns.</summary>
    internal static unsafe Status SocketWithOptions(
        EngineHandle engine, uint family, uint kind, uint flags,
        ReadOnlySpan<(uint Option, ulong Value, byte[]? Bytes)> options, ulong tag, out ulong operation)
    {
        // One block has the bytes of all options. It is not empty, so its address is not null.
        int size = 1;
        foreach ((uint _, ulong _, byte[]? bytes) in options)
        {
            size += bytes?.Length ?? 0;
        }

        byte[] block = new byte[size];
        RawSocketOption[] raw = new RawSocketOption[options.Length];
        fixed (byte* start = block)
        {
            int offset = 0;
            for (int index = 0; index < raw.Length; index++)
            {
                (uint option, ulong value, byte[]? bytes) = options[index];
                if (bytes is null)
                {
                    raw[index] = new RawSocketOption(option, value, 0, 0);
                    continue;
                }

                bytes.CopyTo(block, offset);
                raw[index] = new RawSocketOption(option, value, (nint)(start + offset), (nuint)bytes.Length);
                offset += bytes.Length;
            }

            return SocketWithOptions(
                engine, family, kind, flags, raw, (nuint)raw.Length, tag, out operation);
        }
    }

    [LibraryImport(Library, EntryPoint = "charon_bind")]
    internal static partial Status Bind(
        EngineHandle engine, ulong socket, in RawAddress address, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_listen")]
    internal static partial Status Listen(
        EngineHandle engine, ulong socket, uint backlog, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_accept")]
    internal static partial Status Accept(
        EngineHandle engine, ulong socket, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_accept_stream")]
    internal static partial Status AcceptStream(
        EngineHandle engine, ulong socket, uint credit, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_receive_stream")]
    internal static partial Status ReceiveStream(
        EngineHandle engine, ulong socket, uint credit, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_read_stream")]
    internal static partial Status ReadStream(
        EngineHandle engine, ulong file, uint credit, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_stream_credit")]
    internal static partial Status StreamCredit(EngineHandle engine, ulong operation, uint items);

    [LibraryImport(Library, EntryPoint = "charon_connect")]
    internal static partial Status Connect(
        EngineHandle engine, ulong socket, in RawAddress address, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_receive")]
    internal static partial Status Receive(
        EngineHandle engine, ulong socket, nuint length, ulong tag, out ulong operation);

    /// <summary>The library copies the data before this returns.</summary>
    [LibraryImport(Library, EntryPoint = "charon_send")]
    internal static partial Status Send(
        EngineHandle engine, ulong socket, ReadOnlySpan<byte> data, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_shutdown")]
    internal static partial Status Shutdown(
        EngineHandle engine, ulong socket, uint how, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_poll")]
    internal static partial Status Poll(
        EngineHandle engine, ulong file, uint interest, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_watch")]
    internal static partial Status Watch(
        EngineHandle engine, ulong file, uint changes, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_fence_wait")]
    internal static partial Status FenceWait(
        EngineHandle engine, ulong file, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_serial_discard")]
    internal static partial Status SerialDiscard(
        EngineHandle engine, ulong file, uint queues, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_serial_exclusive")]
    internal static partial Status SerialExclusive(
        EngineHandle engine, ulong file, uint exclusive, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_serial_drain")]
    internal static partial Status SerialDrain(
        EngineHandle engine, ulong file, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_serial_wait")]
    internal static partial Status SerialWait(
        EngineHandle engine, ulong file, uint events, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_serial_configure")]
    internal static partial Status SerialConfigure(
        EngineHandle engine, ulong file, in RawSerial settings, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_i2c_functions")]
    internal static partial Status I2cFunctions(
        EngineHandle engine, ulong file, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_i2c_select")]
    internal static partial Status I2cSelect(
        EngineHandle engine, ulong file, byte address, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_i2c_transfer")]
    internal static partial Status I2cTransfer(
        EngineHandle engine, ulong file, uint transfer, byte command, ushort value, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_fcntl")]
    internal static partial Status Fcntl(
        EngineHandle engine, ulong file, int command, ReadOnlySpan<int> value, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_unsafe_fcntl")]
    internal static partial Status UnsafeFcntl(
        EngineHandle engine, ulong file, int command, uint argument, int value,
        ReadOnlySpan<byte> data, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_unsafe_ioctl")]
    internal static partial Status UnsafeIoctl(
        EngineHandle engine, ulong file, ulong request, uint argument, int value,
        ReadOnlySpan<byte> data, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_unsafe_uring_command")]
    internal static partial Status UnsafeUringCommand(
        EngineHandle engine, ulong file, uint command, ReadOnlySpan<byte> payload, nuint payloadLength,
        ReadOnlySpan<byte> data, nuint length, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_socket_address")]
    internal static partial Status SocketAddress(
        EngineHandle engine, ulong socket, uint peer, out RawAddress address);

    [LibraryImport(Library, EntryPoint = "charon_chain_new")]
    internal static partial Status ChainNew(out EngineHandle chain);

    [LibraryImport(Library, EntryPoint = "charon_chain_submit")]
    internal static partial Status ChainSubmit(
        EngineHandle engine, EngineHandle chain, [Out] ulong[] operations, nuint count);

    [LibraryImport(Library, EntryPoint = "charon_deadline")]
    internal static partial Status Deadline(
        EngineHandle engine, ulong nanoseconds, ulong tag, out ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_cancel_tag")]
    internal static partial Status CancelTag(EngineHandle engine, ulong tag);

    [LibraryImport(Library, EntryPoint = "charon_cancel")]
    internal static partial Status Cancel(EngineHandle engine, ulong operation);

    [LibraryImport(Library, EntryPoint = "charon_wait")]
    internal static partial Status Wait(EngineHandle engine, ulong limit, out Completion completion);

    [LibraryImport(Library, EntryPoint = "charon_completion_free")]
    internal static partial void CompletionFree(ref Completion completion);

    /// <summary>A copy of the bytes that were read.</summary>
    internal static byte[] Data(in Completion completion) =>
        Copy(completion.Data, completion.DataLength);

    /// <summary>A copy of the parts of a vectored read.</summary>
    internal static byte[][] Parts(in Completion completion)
    {
        // With a value, the second one is the end of a pipe.
        byte[][] parts = new byte[completion.Carries == CarriesParts ? checked((int)completion.Second) : 0][];
        for (int index = 0; index < parts.Length; index++)
        {
            nint data = CompletionPart(completion, (nuint)index, out nuint length);
            parts[index] = Copy(data, length);
        }

        return parts;
    }

    /// <summary>
    /// The addresses that a lookup found, or the sender of a datagram if the system told.
    /// </summary>
    internal static RawAddress[] Addresses(in Completion completion)
    {
        List<RawAddress> found = [];
        while (CompletionAddress(completion, (nuint)found.Count, out RawAddress address).Kind == 0)
        {
            found.Add(address);
        }

        return [.. found];
    }

    /// <summary>The numbers of the files that a message brought.</summary>
    internal static ulong[] Files(in Completion completion)
    {
        List<ulong> found = [];
        while (CompletionFile(completion, (nuint)found.Count, out ulong file).Kind == 0)
        {
            found.Add(file);
        }

        return [.. found];
    }

    /// <summary>The number of the opened file, or 0.</summary>
    internal static ulong Opened(in Completion completion) =>
        completion.Carries is CarriesFile or CarriesPipe ? completion.Value : 0;

    private static byte[] Copy(nint from, nuint length)
    {
        if (length == 0)
        {
            return [];
        }

        byte[] data = new byte[checked((int)length)];
        Marshal.Copy(from, data, 0, data.Length);
        return data;
    }
}
