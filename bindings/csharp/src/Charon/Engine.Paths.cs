using System.Text;
using Charon.Interop;

namespace Charon;

/// <content>The operations on paths.</content>
public sealed partial class Engine
{
    /// <summary>Opens a file on the engine. A canceled task leaves no file open.</summary>
    /// <param name="path">The file.</param>
    /// <param name="modes">How to open it.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<CharonFile> OpenAsync(
        Location path,
        OpenModes modes = OpenModes.Read,
        CancellationToken cancellationToken = default)
    {
        byte[] name = path.Bytes();
        ulong start = path.Number;
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Open(engine, start, name, (nuint)name.Length, (uint)modes, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return new CharonFile(this, ended.Value);
    }

    /// <summary>Creates a socket. If this is canceled, no socket stays open.</summary>
    /// <param name="address">The kind of its addresses.</param>
    /// <param name="kind">How it carries data.</param>
    /// <param name="options">Its options.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<CharonSocket> CreateSocketAsync(
        AddressKind address,
        SocketKind kind = SocketKind.Stream,
        SocketOptions options = SocketOptions.None,
        CancellationToken cancellationToken = default)
    {
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Socket(engine, (uint)address, (uint)kind, (uint)options, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return new CharonSocket(this, ended.Value);
    }

    /// <summary>
    /// Creates a socket with settings, each of which may occur once. They are set before anything else
    /// can use the socket, and if one fails there is none.
    /// </summary>
    /// <param name="address">The kind of its addresses.</param>
    /// <param name="kind">How it carries data.</param>
    /// <param name="options">Its options.</param>
    /// <param name="settings">Its settings.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<CharonSocket> CreateSocketAsync(
        AddressKind address,
        SocketKind kind,
        SocketOptions options,
        IEnumerable<SocketSetting> settings,
        CancellationToken cancellationToken = default)
    {
        (uint Option, ulong Value, byte[]? Bytes)[] raw =
            [.. settings.Select(setting => (setting.Option, setting.Value, setting.Bytes))];
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.SocketWithOptions(
                engine, (uint)address, (uint)kind, (uint)options, raw, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return new CharonSocket(this, ended.Value);
    }

    /// <summary>Creates a pipe. If this is canceled, no end stays open.</summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<CharonPipe> CreatePipeAsync(CancellationToken cancellationToken = default)
    {
        Ended ended = await RunAsync(Native.Pipe, cancellationToken).ConfigureAwait(false);
        return new CharonPipe(new CharonFile(this, ended.Value), new CharonFile(this, ended.Second));
    }

    /// <summary>
    /// Starts a program. Disposing of the engine does not end the child. If this is canceled once the
    /// program runs, it still returns the child.
    /// </summary>
    /// <param name="command">What to start.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The child, which must be waited for or released.</returns>
    public async Task<Child> SpawnAsync(
        Command command, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        byte[] program = Encoding.UTF8.GetBytes(command.Program);
        byte[] arguments = Command.Block(command.Arguments);
        byte[] environment = Command.Block(command.Variables());
        byte[] directory = Encoding.UTF8.GetBytes(command.Directory ?? "");
        RawCommand raw = new()
        {
            Input = command.StandardInput?.Number ?? 0,
            Output = command.StandardOutput?.Number ?? 0,
            Error = command.StandardError?.Number ?? 0,
            Flags = command.InheritEnvironment ? 1u : 0,
        };
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
            {
                Status started = Native.Spawn(
                    engine, raw, program, arguments, environment, directory, tag, out operation);
                if (started.Kind == 0)
                {
                    command.StandardInput?.Forget();
                    command.StandardOutput?.Forget();
                    command.StandardError?.Forget();
                }

                return started;
            },
            cancellationToken).ConfigureAwait(false);
        return new Child(this, ended.Value, (uint)ended.Second);
    }

    /// <summary>
    /// Finds up to 16 addresses of a host. Except on Windows this needs
    /// <see cref="Quirks.DnsMayBlock"/>: a lookup that runs cannot be canceled.
    /// </summary>
    /// <param name="host">The name of the host.</param>
    /// <param name="port">The port that each address gets.</param>
    /// <param name="kind">IPv4 or IPv6, or null for both.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<IReadOnlyList<Address>> ResolveAsync(
        string host,
        int port = 0,
        AddressKind? kind = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(port);
        byte[] name = Encoding.UTF8.GetBytes(host);
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.Resolve(
                engine, name, (nuint)name.Length, (uint)port, (uint)(kind ?? 0), tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return Array.ConvertAll(ended.Addresses ?? [], address => Address.From(address));
    }

    /// <summary>Reads the metadata of a file.</summary>
    /// <param name="path">The file.</param>
    /// <param name="followLinks">Whether to use the target of a symbolic link or the link itself.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<FileMetadata> GetMetadataAsync(
        Location path, bool followLinks = true, CancellationToken cancellationToken = default)
    {
        byte[] name = path.Bytes();
        ulong start = path.Number;
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Stat(engine, start, name, (nuint)name.Length, followLinks ? 0u : 1u, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return ended.Found is Found found
            ? new FileMetadata(found)
            : throw new CharonException(ErrorKind.Other);
    }

    /// <summary>Creates a directory.</summary>
    /// <param name="path">Its path.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task CreateDirectoryAsync(
        Location path, CancellationToken cancellationToken = default)
    {
        byte[] name = path.Bytes();
        ulong start = path.Number;
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.CreateDirectory(engine, start, name, (nuint)name.Length, tag, out operation),
            cancellationToken);
    }

    /// <summary>Removes a file, or a symbolic link itself.</summary>
    /// <param name="path">The file.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task RemoveFileAsync(
        Location path, CancellationToken cancellationToken = default)
    {
        byte[] name = path.Bytes();
        ulong start = path.Number;
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.RemoveFile(engine, start, name, (nuint)name.Length, tag, out operation),
            cancellationToken);
    }

    /// <summary>Removes an empty directory.</summary>
    /// <param name="path">The directory.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task RemoveDirectoryAsync(
        Location path, CancellationToken cancellationToken = default)
    {
        byte[] name = path.Bytes();
        ulong start = path.Number;
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.RemoveDirectory(engine, start, name, (nuint)name.Length, tag, out operation),
            cancellationToken);
    }

    /// <summary>Renames a file or directory. It replaces a file that has the new name.</summary>
    /// <param name="from">The old name.</param>
    /// <param name="to">The new name.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task RenameAsync(
        Location from, Location to, CancellationToken cancellationToken = default)
    {
        byte[] old = from.Bytes();
        byte[] made = to.Bytes();
        (ulong first, ulong second) = (from.Number, to.Number);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Rename(engine, first, old, (nuint)old.Length, second, made, (nuint)made.Length, tag, out operation),
            cancellationToken);
    }

    /// <summary>Creates a symbolic link.</summary>
    /// <param name="path">The link.</param>
    /// <param name="target">What it says.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task CreateSymbolicLinkAsync(
        Location path, string target, CancellationToken cancellationToken = default)
    {
        byte[] name = path.Bytes();
        ulong start = path.Number;
        byte[] says = Encoding.UTF8.GetBytes(target);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Symlink(engine, says, (nuint)says.Length, start, name, (nuint)name.Length, tag, out operation),
            cancellationToken);
    }

    /// <summary>Gives a file another name.</summary>
    /// <param name="from">The file.</param>
    /// <param name="to">The new name.</param>
    /// <param name="followLinks">Whether to use the target of a symbolic link or the link itself.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task LinkAsync(
        Location from, Location to, bool followLinks = true, CancellationToken cancellationToken = default)
    {
        byte[] old = from.Bytes();
        byte[] made = to.Bytes();
        (ulong first, ulong second) = (from.Number, to.Number);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Link(engine, first, old, (nuint)old.Length, second, made, (nuint)made.Length,
                    followLinks ? 0u : 1u, tag, out operation),
            cancellationToken);
    }

    /// <summary>Reads an extended attribute.</summary>
    /// <param name="path">The file.</param>
    /// <param name="name">The name of the attribute.</param>
    /// <param name="size">The most bytes that its value may have.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task<byte[]> GetAttributeAsync(
        string path, string name, int size, CancellationToken cancellationToken = default) =>
        GetAttributeAsync(0, path, name, size, cancellationToken);

    /// <summary>Writes a copy of the value to an extended attribute.</summary>
    /// <param name="path">The file.</param>
    /// <param name="name">The name of the attribute.</param>
    /// <param name="value">Its value.</param>
    /// <param name="mode">Whether it may or must exist.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SetAttributeAsync(
        string path,
        string name,
        ReadOnlyMemory<byte> value,
        AttributeMode mode = AttributeMode.Set,
        CancellationToken cancellationToken = default) =>
        SetAttributeAsync(0, path, name, value, mode, cancellationToken);

    internal async Task<byte[]> GetAttributeAsync(
        ulong file, string path, string name, int size, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        byte[] owner = Encoding.UTF8.GetBytes(path);
        byte[] key = Encoding.UTF8.GetBytes(name);
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.GetAttribute(
                engine, file, owner, (nuint)owner.Length, key, (nuint)key.Length, (nuint)size, tag,
                out operation),
            cancellationToken).ConfigureAwait(false);
        return ended.Data;
    }

    internal Task SetAttributeAsync(
        ulong file,
        string path,
        string name,
        ReadOnlyMemory<byte> value,
        AttributeMode mode,
        CancellationToken cancellationToken)
    {
        byte[] owner = Encoding.UTF8.GetBytes(path);
        byte[] key = Encoding.UTF8.GetBytes(name);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.SetAttribute(
                engine, file, owner, (nuint)owner.Length, key, (nuint)key.Length, value.Span,
                (nuint)value.Length, (uint)mode, tag, out operation),
            cancellationToken);
    }
}
