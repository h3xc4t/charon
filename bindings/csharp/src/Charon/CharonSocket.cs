using System.Runtime.CompilerServices;
using System.Text;
using Charon.Interop;

namespace Charon;

/// <summary>How a socket carries data.</summary>
public enum SocketKind
{
    /// <summary>Neither. The engine refuses it.</summary>
    None = 0,

    /// <summary>A byte stream: TCP for IP addresses.</summary>
    Stream = 1,

    /// <summary>Datagrams: UDP for IP addresses.</summary>
    Datagram = 2,

    /// <summary>Packets in sequence.</summary>
    Sequenced = 3,
}

/// <summary>Options of a new socket.</summary>
[Flags]
public enum SocketOptions
{
    /// <summary>No option.</summary>
    None = 0,

    /// <summary>Send small amounts at once.</summary>
    NoDelay = 1,

    /// <summary>Probe idle connections.</summary>
    KeepAlive = 2,

    /// <summary>Allow broadcasts.</summary>
    Broadcast = 4,

    /// <summary>Allow binding to an address that old connections still use.</summary>
    ReuseAddress = 8,

    /// <summary>Let several sockets listen on one port. Not with <see cref="ReuseAddress"/>.</summary>
    SharePort = 16,

    /// <summary>Take IPv6 only.</summary>
    IPv6Only = 32,

    /// <summary>Take IPv4 on an IPv6 socket too. Not with <see cref="IPv6Only"/>.</summary>
    DualStack = 64,
}

/// <summary>The directions of a connection.</summary>
[Flags]
public enum Directions
{
    /// <summary>Neither. The engine refuses it.</summary>
    None = 0,

    /// <summary>What the peer sends.</summary>
    Receive = 1,

    /// <summary>What goes to the peer.</summary>
    Send = 2,

    /// <summary>Both directions.</summary>
    Both = Receive | Send,
}

/// <summary>What a socket, pipe or device is ready for.</summary>
[Flags]
public enum ReadyStates
{
    /// <summary>Nothing.</summary>
    None = 0,

    /// <summary>Reading would not wait.</summary>
    Read = 1,

    /// <summary>There is priority data.</summary>
    Priority = 2,

    /// <summary>Writing would not wait.</summary>
    Write = 4,

    /// <summary>There is an error. Only in results.</summary>
    Error = 8,

    /// <summary>The other end hung up. Only in results.</summary>
    HangUp = 16,
}

/// <summary>An option of a stream socket. A system refuses one that it does not have.</summary>
public enum StreamOption
{
    /// <summary>None. The engine refuses it.</summary>
    None = 0,

    /// <summary>Send small amounts at once: 0 or 1.</summary>
    NoDelay = 1,

    /// <summary>Probe an idle connection: 0 or 1.</summary>
    KeepAlive = 2,

    /// <summary>
    /// 0 makes closing reset the connection, and <see cref="CharonSocket.LingerOff"/> undoes that.
    /// Other values are refused.
    /// </summary>
    Linger = 3,

    /// <summary>The size of the receive buffer.</summary>
    ReceiveBuffer = 4,

    /// <summary>The size of the send buffer.</summary>
    SendBuffer = 5,

    /// <summary>The time to live of IPv4 packets.</summary>
    TimeToLive = 6,

    /// <summary>The hop limit of IPv6 packets.</summary>
    HopLimit = 7,

    /// <summary>The type of service of IPv4 packets.</summary>
    TypeOfService = 8,

    /// <summary>The traffic class of IPv6 packets.</summary>
    TrafficClass = 9,

    /// <summary>
    /// The unsent bytes below which the socket is ready to write. Linux and Apple systems.
    /// </summary>
    NotSentLow = 10,

    /// <summary>
    /// The bytes that make the socket ready to read, at least 1. Not on Windows.
    /// </summary>
    ReceiveLow = 11,

    /// <summary>
    /// The largest segment in bytes, at least 1. Not on Windows. Apple systems want a connected
    /// socket.
    /// </summary>
    MaxSegment = 12,

    /// <summary>
    /// The segments received before an acknowledgement. Windows, where version 11 takes only 1.
    /// </summary>
    AckFrequency = 13,

    /// <summary>
    /// Probe an idle connection: the milliseconds before the first probe, shifted left by 32 bits,
    /// plus those between probes. Windows.
    /// </summary>
    KeepAliveTimes = 14,

    /// <summary>
    /// The nanoseconds for which a receive polls the queue of the device. Linux.
    /// </summary>
    BusyPoll = 15,

    /// <summary>
    /// Prefer polling to interrupts: 0 or 1. Linux.
    /// </summary>
    PreferBusyPoll = 16,

    /// <summary>
    /// The packets of one poll. Linux.
    /// </summary>
    BusyPollBudget = 17,

    /// <summary>
    /// The highest rate for sending in bytes per second, where 0xffffffff is no limit. Linux.
    /// </summary>
    MaxPacingRate = 18,

    /// <summary>
    /// The mark for routing. Linux.
    /// </summary>
    Mark = 19,

    /// <summary>
    /// The priority in queues. Linux.
    /// </summary>
    Priority = 20,

    /// <summary>
    /// Acknowledge at once: 0 or 1. The system may turn it off again. Linux.
    /// </summary>
    QuickAck = 21,

    /// <summary>
    /// The nanoseconds for which sent data may stay unacknowledged. 0 restores the default. Linux.
    /// </summary>
    UserTimeout = 22,

    /// <summary>
    /// Retransmit thin streams at a constant interval: 0 or 1. Linux.
    /// </summary>
    ThinLinearTimeouts = 23,

    /// <summary>
    /// Hold back partial segments: 0 or 1. 0 sends them. Linux.
    /// </summary>
    Cork = 24,

    /// <summary>
    /// Hold back partial segments: 0 or 1. Apple systems.
    /// </summary>
    NoPush = 25,

    /// <summary>
    /// The nanoseconds after which connecting fails, in whole seconds. 0 restores the default.
    /// Apple systems.
    /// </summary>
    ConnectTimeout = 26,

    /// <summary>
    /// What the traffic is for, a number of <see cref="ServiceType"/>. Apple systems.
    /// </summary>
    ServiceType = 27,

    /// <summary>
    /// A number that the firewall can match. FreeBSD.
    /// </summary>
    UserCookie = 28,

    /// <summary>
    /// The size of the buffer of a VM socket. Linux.
    /// </summary>
    VsockBuffer = 29,

    /// <summary>
    /// The smallest buffer of a VM socket. Linux.
    /// </summary>
    VsockBufferMin = 30,

    /// <summary>
    /// The largest buffer of a VM socket. Linux.
    /// </summary>
    VsockBufferMax = 31,

    /// <summary>
    /// The nanoseconds for which connecting a VM socket waits. 0 restores the default. Linux.
    /// </summary>
    VsockConnectTimeout = 32,
}

/// <summary>The values of <see cref="StreamOption.ServiceType"/>.</summary>
public enum ServiceType
{
    /// <summary>Ordinary traffic, the default.</summary>
    BestEffort = 0,

    /// <summary>Transfers that nobody waits for.</summary>
    Background = 1,

    /// <summary>Call signalling.</summary>
    Signaling = 2,

    /// <summary>Video of a call.</summary>
    InteractiveVideo = 3,

    /// <summary>Voice of a call.</summary>
    InteractiveVoice = 4,

    /// <summary>Audio and video that reacts to the user.</summary>
    ResponsiveMedia = 5,

    /// <summary>Audio and video that is streamed ahead.</summary>
    StreamingMedia = 6,

    /// <summary>Operation and management of networks.</summary>
    Management = 7,

    /// <summary>Data that a user waits for.</summary>
    ResponsiveData = 8,
}

/// <summary>An option of an IPv4 or IPv6 stream socket whose value is a name.</summary>
public enum NameOption
{
    /// <summary>None. The engine refuses it.</summary>
    None = 0,

    /// <summary>The algorithm for congestion control. Linux and FreeBSD.</summary>
    Congestion = 1,

    /// <summary>The TCP stack. FreeBSD.</summary>
    TcpStack = 2,
}

/// <summary>What <see cref="CharonSocket.ReceiveFromAsync"/> received.</summary>
/// <param name="Length">The number of bytes in the buffer.</param>
/// <param name="Sender">Who sent it, if the system told.</param>
/// <param name="Truncated">Whether the datagram was longer, and the rest is gone.</param>
public readonly record struct Datagram(int Length, Address? Sender, bool Truncated);

/// <summary>A socket of an engine, which closes it at the latest.</summary>
public sealed class CharonSocket : IDisposable
{
    private readonly Engine _engine;

    internal CharonSocket(Engine engine, ulong number)
        : this(engine, new CharonFile(engine, number)) { }

    internal CharonSocket(Engine engine, CharonFile file)
    {
        _engine = engine;
        File = file;
    }

    /// <summary>The socket as a file, which reads, writes and closes it too.</summary>
    public CharonFile File { get; }

    private Task<Engine.Ended> RunAsync(Engine.Start start, CancellationToken cancellationToken) =>
        _engine.RunAsync(start, cancellationToken);

    /// <summary>Gives the socket its own address.</summary>
    /// <param name="address">Port 0 takes a free one, which <see cref="LocalAddress"/> tells.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task BindAsync(Address address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        RawAddress raw = address.ToRaw();
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Bind(engine, File.Number, raw, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Lets the socket take connections. It must have no other operation, and takes none until this
    /// one has ended: <see cref="ErrorKind.Busy"/>.
    /// </summary>
    /// <param name="backlog">How many connections wait at most.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task ListenAsync(int backlog = 128, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(backlog);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Listen(engine, File.Number, (uint)backlog, tag, out operation),
            cancellationToken);
    }

    /// <summary>Takes a connection. If this is canceled, no connection stays open.</summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<CharonSocket> AcceptAsync(CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Accept(engine, File.Number, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return new CharonSocket(_engine, ended.Value);
    }

    /// <summary>
    /// Takes connections with one operation, until the loop or the token ends. It fails with
    /// <see cref="ErrorKind.Busy"/> once no further file fits into the engine.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The loop still gets what has arrived, and then the exception.
    /// </param>
    /// <returns>The connections. Dispose of each. Each loop starts an operation.</returns>
    public async IAsyncEnumerable<CharonSocket> AcceptStreamAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        IAsyncEnumerable<Engine.Ended> connections = _engine.StreamAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.AcceptStream(
                engine, File.Number, Engine.StreamWindow, tag, out operation),
            cancellationToken);
        await foreach (Engine.Ended item in connections.ConfigureAwait(false))
        {
            yield return new CharonSocket(_engine, item.Value);
        }
    }

    /// <summary>
    /// Receives with one operation until the peer ends. Each item has bytes, or one datagram. It
    /// needs <see cref="EngineOptions.StreamBuffers"/>.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The loop still gets what has arrived, and then the exception.
    /// </param>
    /// <returns>The data. Leaving the loop early loses what has arrived.</returns>
    public IAsyncEnumerable<byte[]> ReceiveStreamAsync(
        CancellationToken cancellationToken = default) =>
        _engine.BytesAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.ReceiveStream(
                engine, File.Number, Engine.StreamWindow, tag, out operation),
            cancellationToken);

    /// <summary>
    /// Connects the socket. Dispose of the socket after a failure: its state is unknown.
    /// </summary>
    /// <param name="address">
    /// The peer. A <see cref="UnixAddress"/> needs <see cref="Quirks.UnixPathConnectMayBlock"/>.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task ConnectAsync(Address address, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        RawAddress raw = address.ToRaw();
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Connect(engine, File.Number, raw, tag, out operation),
            cancellationToken);
    }

    /// <summary>Receives into the start of a buffer.</summary>
    /// <param name="buffer">Where the bytes go once the operation has ended.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>
    /// The number of bytes. 0 means that the peer of a stream ended sending.
    /// </returns>
    public async Task<int> ReceiveAsync(
        Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Receive(engine, File.Number, (nuint)buffer.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        ended.Data.CopyTo(buffer);
        return ended.Data.Length;
    }

    /// <summary>
    /// Sends a copy of the data, which may change once this returns. macOS refuses it: write to
    /// <see cref="File"/> there.
    /// </summary>
    /// <param name="data">What to send.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes sent, maybe fewer.</returns>
    public async Task<int> SendAsync(
        ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Send(engine, File.Number, data.Span, (nuint)data.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>
    /// As <see cref="SendAsync"/>, but the kernel reads the library's copy in place, and the task ends
    /// once it has let go of that. This needs io_uring, or <see cref="Quirks.CopyZeroCopySend"/>,
    /// which allows an ordinary send.
    /// </summary>
    /// <param name="data">What to send.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The number of bytes sent, maybe fewer.</returns>
    public async Task<int> SendZeroCopyAsync(
        ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SendZeroCopy(engine, File.Number, data.Span, (nuint)data.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (int)ended.Transferred;
    }

    /// <summary>Sends a copy of the data as one datagram.</summary>
    /// <param name="data">What to send.</param>
    /// <param name="address">
    /// An IPv4 or IPv6 address, or null for the peer of a connected socket.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SendToAsync(
        ReadOnlyMemory<byte> data, Address? address, CancellationToken cancellationToken = default)
    {
        RawAddress[]? raw = address is null ? null : [address.ToRaw()];
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.SendTo(
                engine, File.Number, data.Span, (nuint)data.Length, raw, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// As <see cref="SendToAsync"/>, but without the copy of the kernel, as for
    /// <see cref="SendZeroCopyAsync"/>.
    /// </summary>
    /// <param name="data">What to send.</param>
    /// <param name="address">
    /// An IPv4 or IPv6 address, or null for the peer of a connected socket.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SendToZeroCopyAsync(
        ReadOnlyMemory<byte> data, Address? address, CancellationToken cancellationToken = default)
    {
        RawAddress[]? raw = address is null ? null : [address.ToRaw()];
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.SendToZeroCopy(
                engine, File.Number, data.Span, (nuint)data.Length, raw, tag, out operation),
            cancellationToken);
    }

    /// <summary>Receives one datagram into the start of a buffer.</summary>
    /// <param name="buffer">Where the bytes go once the operation has ended. Not empty.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public async Task<Datagram> ReceiveFromAsync(
        Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.ReceiveFrom(engine, File.Number, (nuint)buffer.Length, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        ended.Data.CopyTo(buffer);
        Address? sender = ended.Addresses is [RawAddress first, ..] ? Address.From(first) : null;
        return new Datagram(ended.Data.Length, sender, ended.Value != 0);
    }

    /// <summary>
    /// Sends copies of open files and a byte over a connected Unix-domain socket. The files stay
    /// open here. Both sides then share the position of a file, and whether a socket or pipe waits.
    /// Windows refuses it.
    /// </summary>
    /// <param name="marker">The byte that goes with them.</param>
    /// <param name="files">1 to 16 files of the same engine.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SendFilesAsync(
        byte marker, IEnumerable<CharonFile> files, CancellationToken cancellationToken = default)
    {
        ulong[] numbers = [.. files.Select(file => file.Number)];
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.SendFiles(
                engine, File.Number, marker, numbers, (nuint)numbers.Length, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Receives one byte and the files that were sent with it. macOS needs
    /// <see cref="Quirks.RecvHandlesLateCloexec"/>. Windows refuses it.
    /// </summary>
    /// <param name="most">
    /// The most files, up to 16, for which the engine needs room. If more come, all are closed:
    /// <see cref="ErrorKind.LimitReached"/>.
    /// </param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The byte and the files, or null at the end of the connection.</returns>
    public async Task<ReceivedFiles?> ReceiveFilesAsync(
        int most = 16, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(most);
        Engine.Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.ReceiveFiles(engine, File.Number, (nuint)most, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return ended.Transferred == 0
            ? null
            : new ReceivedFiles(
                (byte)ended.Value,
                [.. (ended.Files ?? []).Select(number => new CharonFile(_engine, number))]);
    }

    /// <summary>
    /// For <see cref="StreamOption.Linger"/>: the system sends what is left after closing.
    /// </summary>
    public const ulong LingerOff = ulong.MaxValue;

    /// <summary>Sets an option of an IPv4 or IPv6 stream socket to a name.</summary>
    /// <param name="option">Which.</param>
    /// <param name="name">The name.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SetOptionAsync(
        NameOption option, string name, CancellationToken cancellationToken = default)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(name);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) => Native.SetOptionName(
                engine, File.Number, (uint)option, bytes, (nuint)bytes.Length, tag, out operation),
            cancellationToken);
    }

    /// <summary>Sets an option of a stream socket.</summary>
    /// <param name="option">Which.</param>
    /// <param name="value">Its value.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task SetOptionAsync(
        StreamOption option, ulong value, CancellationToken cancellationToken = default) =>
        RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SetOption(engine, File.Number, (uint)option, value, tag, out operation),
            cancellationToken);

    /// <summary>Ends one or both directions of the connection.</summary>
    /// <param name="directions">Which.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    public Task ShutdownAsync(Directions directions, CancellationToken cancellationToken = default) =>
        RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Shutdown(engine, File.Number, (uint)directions, tag, out operation),
            cancellationToken);

    /// <summary>The address of the socket.</summary>
    /// <exception cref="CharonException">The system has none, or the socket is closed.</exception>
    public Address LocalAddress() => _engine.SocketAddress(File.Number, peer: false);

    /// <summary>The address of the peer.</summary>
    /// <exception cref="CharonException">
    /// <see cref="ErrorKind.NotConnected"/>: there is none.
    /// </exception>
    public Address PeerAddress() => _engine.SocketAddress(File.Number, peer: true);

    /// <summary>Closes the socket, as <see cref="CharonFile.Dispose"/> does.</summary>
    public void Dispose() => File.Dispose();
}
