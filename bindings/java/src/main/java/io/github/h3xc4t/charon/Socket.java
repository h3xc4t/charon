package io.github.h3xc4t.charon;

import static java.nio.charset.StandardCharsets.UTF_8;

import io.github.h3xc4t.charon.internal.Native;

import org.jspecify.annotations.Nullable;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.time.Instant;
import java.util.List;
import java.util.OptionalInt;

/** A socket of an engine, which closes it at the latest. */
public final class Socket implements AutoCloseable {
    private final Engine engine;
    private final OpenFile file;

    Socket(Engine engine, long number) {
        this(engine, new OpenFile(engine, number));
    }

    Socket(Engine engine, OpenFile file) {
        this.engine = engine;
        this.file = file;
    }

    /** The socket as a file, which reads, writes and closes it too. */
    public OpenFile file() {
        return file;
    }

    /** Gives the socket its own address. Port 0 takes a free one: see {@link #localAddress}. */
    public Operation<@Nullable Void> bind(Address address) {
        Native.Address raw = raw(address);
        return engine.act((api, tag) -> api.bind(file.number, raw, tag));
    }

    /**
     * Lets the socket take connections, of which at most {@code backlog} wait. The socket must have
     * no other operation, and takes none until this one has ended: {@link ErrorKind#BUSY}.
     */
    public Operation<@Nullable Void> listen(int backlog) {
        if (backlog < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return engine.act((api, tag) -> api.listen(file.number, backlog, tag));
    }

    /** Takes a connection. If the operation is canceled, no connection stays open. */
    public Operation<Socket> accept() {
        return engine.run(
                (api, tag) -> api.accept(file.number, tag),
                completion -> new Socket(engine, completion.value()));
    }

    /**
     * Takes connections with one operation. It fails with {@link ErrorKind#BUSY} once no further
     * file fits into the engine.
     */
    public ItemStream<Socket> acceptStream() {
        return engine.stream(
                (api, tag) -> api.acceptStream(file.number, ItemStream.WINDOW, tag),
                completion -> new Socket(engine, completion.value()));
    }

    /**
     * Receives with one operation until the peer ends. Each item has bytes, or one datagram. It
     * needs {@link Engine.Config#streamBuffers}.
     */
    public ItemStream<byte[]> receiveStream() {
        return engine.stream(
                (api, tag) -> api.receiveStream(file.number, ItemStream.WINDOW, tag),
                Native.Completion::data);
    }

    /**
     * Connects the socket. Close the socket after a failure: its state is unknown. The path of a
     * Unix-domain socket needs {@link Quirk#UNIX_PATH_CONNECT_MAY_BLOCK}.
     */
    public Operation<@Nullable Void> connect(Address address) {
        Native.Address raw = raw(address);
        return engine.act((api, tag) -> api.connect(file.number, raw, tag));
    }

    /** Receives up to {@code size} bytes. No bytes mean that the peer of a stream ended sending. */
    public Operation<byte[]> receive(int size) {
        if (size < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return engine.run(
                (api, tag) -> api.receive(file.number, size, tag), Native.Completion::data);
    }

    /**
     * Sends a copy of the data. The result is the number of bytes, maybe fewer. macOS refuses it:
     * write to {@link #file} there.
     */
    public Operation<Integer> send(byte[] data) {
        return engine.run(
                (api, tag) -> api.send(file.number, data, tag), Native.Completion::transferred);
    }

    /**
     * As {@link #send}, but the kernel reads the library's copy in place, and the operation ends
     * once it has let go of that. It needs io_uring, or {@link Quirk#COPY_ZERO_COPY_SEND}, which
     * allows an ordinary send.
     */
    public Operation<Integer> sendZeroCopy(byte[] data) {
        return engine.run(
                (api, tag) -> api.sendZeroCopy(file.number, data, tag),
                Native.Completion::transferred);
    }

    /** Sends one datagram to an IPv4 or IPv6 address. */
    public Operation<@Nullable Void> sendDatagram(byte[] data, Address to) {
        Native.Address raw = raw(to);
        return engine.act((api, tag) -> api.sendTo(file.number, data, raw, tag));
    }

    /** Sends one datagram to the peer of a connected socket. */
    public Operation<@Nullable Void> sendDatagram(byte[] data) {
        return engine.act((api, tag) -> api.sendTo(file.number, data, null, tag));
    }

    /** Sends one datagram to an address without the copy of the kernel: {@link #sendZeroCopy}. */
    public Operation<@Nullable Void> sendDatagramZeroCopy(byte[] data, Address to) {
        Native.Address raw = raw(to);
        return engine.act((api, tag) -> api.sendToZeroCopy(file.number, data, raw, tag));
    }

    /** Sends one datagram to the peer without the copy of the kernel: {@link #sendZeroCopy}. */
    public Operation<@Nullable Void> sendDatagramZeroCopy(byte[] data) {
        return engine.act((api, tag) -> api.sendToZeroCopy(file.number, data, null, tag));
    }

    /** Receives up to {@code size} bytes, at least 1, of one datagram. */
    public Operation<Datagram> receiveDatagram(int size) {
        if (size < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return engine.run(
                (api, tag) -> api.receiveFrom(file.number, size, tag),
                completion -> {
                    List<Native.Address> sender = completion.addresses();
                    return new Datagram(
                            completion.data(),
                            sender.isEmpty() ? null : address(sender.getFirst()),
                            completion.value() != 0,
                            details(completion.datagram()));
                });
    }

    /** Sends one datagram with details to an address, or without one to the peer. */
    public Operation<@Nullable Void> sendMessage(
            byte[] data, @Nullable Address to, SendDetails details) {
        Native.Address target = to == null ? null : raw(to);
        InetAddress from = details.source();
        Native.Address source = from == null ? null : raw(Address.of(from, 0));
        return engine.act((api, tag) ->
                api.sendMessage(
                        file.number,
                        data,
                        target,
                        source,
                        details.networkInterface(),
                        details.segmentSize(),
                        details.transmitTime(),
                        details.zeroCopy(),
                        tag));
    }

    /**
     * Waits for the time at which a datagram was sent, which {@link StreamOption#TRANSMIT_REPORTS}
     * turns on. It is null for an error of the socket instead. Linux.
     */
    public Operation<@Nullable TransmitReport> receiveTransmitReport() {
        return engine.run(
                (api, tag) -> api.receiveTransmitReport(file.number, tag),
                completion -> {
                    Native.Details found = completion.datagram();
                    TransmitReport.Stage stage =
                            switch (found.transmitStage()) {
                                case 1 -> TransmitReport.Stage.SCHEDULED;
                                case 2 -> TransmitReport.Stage.SENT;
                                case 3 -> TransmitReport.Stage.ACKNOWLEDGED;
                                default -> null;
                            };
                    return stage == null
                            ? null
                            : new TransmitReport(
                                    found.transmitId(), stage, instant(found.timestamp()));
                });
    }

    private static Instant instant(long nanoseconds) {
        return Instant.ofEpochSecond(0, nanoseconds);
    }

    private static DatagramDetails details(Native.Details found) {
        int known = found.known();
        return new DatagramDetails(
                (known & 1) == 0 ? null : instant(found.timestamp()),
                (known & 2) == 0 ? OptionalInt.empty() : OptionalInt.of(found.hopLimit()),
                (known & 4) == 0 ? OptionalInt.empty() : OptionalInt.of(found.trafficClass()),
                (known & 8) == 0 ? null : ip(found.destination()),
                found.networkInterface(),
                found.segmentSize(),
                (known & 32) != 0,
                (known & 64) != 0);
    }

    /**
     * Sends copies of 1 to 16 open files and a byte over a connected Unix-domain socket. The files
     * stay open here. Both sides then share the position of a file, and whether a socket or pipe
     * waits. Windows refuses it.
     */
    public Operation<@Nullable Void> sendFiles(byte marker, List<OpenFile> files) {
        long[] numbers = files.stream().mapToLong(sent -> sent.number).toArray();
        return engine.act((api, tag) -> api.sendFiles(file.number, marker, numbers, tag));
    }

    /**
     * Receives one byte and up to {@code most} files that were sent with it, at most 16. The result
     * is null at the end of the connection. If nobody takes the result, no file stays open.
     *
     * <p>The engine needs room for {@code most} more files. If more of them come, all are closed:
     * {@link ErrorKind#LIMIT_REACHED}. macOS needs {@link Quirk#RECV_HANDLES_LATE_CLOEXEC}. Windows
     * refuses it.
     */
    public Operation<@Nullable ReceivedFiles> receiveFiles(int most) {
        if (most < 0) {
            throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        }
        return engine.run(
                (api, tag) -> api.receiveFiles(file.number, most, tag),
                completion ->
                        completion.transferred() == 0
                                ? null
                                : new ReceivedFiles(
                                        (byte) completion.value(),
                                        completion.files().stream()
                                                .map(number -> new OpenFile(engine, number))
                                                .toList()));
    }

    /** Sets an option to a name. */
    public Operation<@Nullable Void> setOption(NameOption option, String name) {
        return engine.act((api, tag) -> api.setOptionName(file.number, option.number, name, tag));
    }

    /** Sets an option. */
    public Operation<@Nullable Void> setOption(StreamOption option, long value) {
        return engine.act((api, tag) -> api.setOption(file.number, option.number, value, tag));
    }

    /** Ends one or both directions of the connection. */
    public Operation<@Nullable Void> shutdown(Direction direction) {
        return engine.act((api, tag) -> api.shutdown(file.number, direction.number, tag));
    }

    /** The address of the socket. */
    public Address localAddress() {
        return address(engine.use(api -> api.address(file.number, false)));
    }

    /**
     * The address of the peer.
     *
     * @throws CharonException {@link ErrorKind#NOT_CONNECTED} if there is none
     */
    public Address peerAddress() {
        return address(engine.use(api -> api.address(file.number, true)));
    }

    /** Closes the socket, as {@link OpenFile#close} does. */
    @Override
    public void close() {
        file.close();
    }

    private static Native.Address raw(Address address) {
        return switch (address) {
            case Address.Ip(InetSocketAddress ip) ->
                    switch (ip.getAddress()) {
                        case Inet4Address four ->
                                new Native.Address(
                                        Address.Family.IPV4.number,
                                        ip.getPort(),
                                        0,
                                        four.getAddress());
                        case Inet6Address six ->
                                new Native.Address(
                                        Address.Family.IPV6.number,
                                        ip.getPort(),
                                        six.getScopeId(),
                                        six.getAddress());
                        case null, default -> throw new CharonException(ErrorKind.INVALID_INPUT, 0);
                    };
            case Address.Unix(String path) ->
                    new Native.Address(Address.Family.UNIX.number, 0, 0, path.getBytes(UTF_8));
            case Address.UnixAbstract abstracted ->
                    new Native.Address(
                            Address.Family.UNIX_ABSTRACT.number, 0, 0, abstracted.name());
            case Address.Vsock(int cid, int port) ->
                    new Native.Address(Address.Family.VSOCK.number, port, cid, new byte[0]);
            case Address.Unnamed() -> throw new CharonException(ErrorKind.INVALID_INPUT, 0);
        };
    }

    static Address address(Native.Address raw) {
        return switch (raw.family()) {
            case 0 -> new Address.Unnamed();
            case 1, 2 -> new Address.Ip(new InetSocketAddress(ip(raw), raw.port()));
            case 3 -> new Address.Unix(path(raw.bytes()));
            case 4 -> new Address.UnixAbstract(raw.bytes());
            case 5 -> new Address.Vsock(raw.number(), raw.port());
            default -> throw new CharonException(ErrorKind.UNSUPPORTED, 0);
        };
    }

    private static String path(byte[] bytes) {
        try {
            return UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException notText) {
            throw new CharonException(ErrorKind.UNSUPPORTED, 0);
        }
    }

    private static InetAddress ip(Native.Address raw) {
        try {
            // The other method turns an IPv4 address inside an IPv6 one into IPv4.
            return raw.family() == Address.Family.IPV6.number
                    ? Inet6Address.getByAddress(null, raw.bytes(), raw.number())
                    : InetAddress.getByAddress(raw.bytes());
        } catch (UnknownHostException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
