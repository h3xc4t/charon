package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Objects.requireNonNull;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;
import java.util.stream.Stream;

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class FilesTest {
    /** The kind of a refusal or a failure, or null. */
    private static @Nullable ErrorKind failure(Supplier<? extends Operation<?>> start) {
        try {
            var _ = start.get().join();
            return null;
        } catch (CharonException refused) {
            return refused.kind();
        } catch (CompletionException failed) {
            return assertInstanceOf(CharonException.class, failed.getCause()).kind();
        }
    }

    private static void done(Supplier<? extends Operation<?>> start) {
        assertEquals(null, failure(start));
    }

    private static Socket setSocket(Engine engine, SocketKind kind, SocketSetting... settings) {
        return engine.socket(Address.Family.IPV4, kind, List.of(settings)).join();
    }

    /** Not every system and file system has each operation. */
    private static boolean optional(Supplier<? extends Operation<?>> start) {
        ErrorKind kind = failure(start);
        assertTrue(kind == null || kind == ErrorKind.UNSUPPORTED, () -> "" + kind);
        return kind == null;
    }

    @Test
    void pathsStartAtAnOpenDirectory(@TempDir Path base) throws IOException {
        try (Engine engine = new Engine()) {
            OpenFile top = engine.openAt(Location.of(base), OpenMode.READ).join();
            done(() -> engine.createDirectory(top.at("d")));
            Supplier<Operation<OpenFile>> create =
                    () ->
                            engine.openAt(
                                    top.at("a"),
                                    OpenMode.WRITE,
                                    OpenMode.CREATE,
                                    OpenMode.EXCLUSIVE);
            OpenFile file = create.get().join();
            assertEquals(ErrorKind.ALREADY_EXISTS, failure(create));
            assertEquals(
                    ErrorKind.NOT_A_DIRECTORY, failure(() -> engine.createDirectory(file.at("b"))));
            done(() -> file.truncate(12));
            assertEquals(ErrorKind.INVALID_INPUT, failure(() -> file.truncate(-1)));
            done(file::syncData);
            done(file::sync);
            Metadata found = engine.metadata(top.at("a")).join();
            assertEquals(12, found.size());
            assertEquals(FileKind.FILE, found.kind());
            assertNotNull(found.modified());
            done(file::closeAsync);
            assertEquals(ErrorKind.BAD_DESCRIPTOR, failure(file::closeAsync));

            done(() -> engine.rename(top.at("a"), top.at("b")));
            done(() -> engine.link(top.at("b"), top.at("c")));
            if (!System.getProperty("os.name", "").startsWith("Windows")) {
                done(() -> engine.createSymlink(top.at("s"), Path.of("b")));
                Metadata link = engine.metadata(top.at("s"), LinkOption.NOFOLLOW_LINKS).join();
                assertEquals(FileKind.SYMLINK, link.kind());
                done(() -> engine.removeFile(top.at("s")));
            }
            done(() -> engine.removeFile(top.at("b")));
            done(() -> engine.removeFile(top.at("c")));
            done(() -> engine.removeDirectory(top.at("d")));
            assertEquals(ErrorKind.NOT_FOUND, failure(() -> engine.metadata(top.at("b"))));
        }
        try (Stream<Path> left = Files.list(base)) {
            assertEquals(0, left.count());
        }
    }

    @Test
    void locksAttributesAndSpace(@TempDir Path directory) {
        Path path = directory.resolve("file");
        try (Engine engine = new Engine()) {
            Location place = Location.of(path);
            OpenFile one =
                    engine.openAt(place, OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE).join();
            OpenFile two = engine.openAt(place, OpenMode.READ, OpenMode.WRITE).join();
            Supplier<Operation<@Nullable Void>> share =
                    () -> two.lock(ByteRange.ALL, LockMode.SHARED, LockMode.NO_WAIT);
            done(() -> one.lock(ByteRange.ALL, LockMode.NO_WAIT));
            assertEquals(ErrorKind.WOULD_BLOCK, failure(share));
            done(() -> one.unlock(ByteRange.ALL));
            done(share);

            boolean _ = optional(() -> one.syncRange(ByteRange.ALL, SyncStep.WRITE));
            boolean _ = optional(() -> one.advise(ByteRange.ALL, Advice.RANDOM));
            boolean _ =
                    optional(() ->
                            one.allocate(new ByteRange(0, 4096), Allocation.RESERVE_KEEP_SIZE));
            byte[] value = {1, 2, 3};
            if (optional(() -> one.setAttribute("user.charon", value, AttributeMode.SET))) {
                assertArrayEquals(value, one.attribute("user.charon", 16).join());
                assertArrayEquals(value, engine.attribute(path, "user.charon", 16).join());
                assertEquals(
                        ErrorKind.ALREADY_EXISTS,
                        failure(() ->
                                engine.setAttribute(
                                        path, "user.charon", value, AttributeMode.CREATE)));
            }
        }
    }

    @Test
    void vectored(@TempDir Path directory) {
        try (Engine engine = new Engine()) {
            Location place = Location.of(directory.resolve("file"));
            OpenFile file =
                    engine.openAt(place, OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE).join();
            assertEquals(
                    6, file.writeVectored(0, "one".getBytes(UTF_8), "two".getBytes(UTF_8)).join());
            List<byte[]> parts = file.readVectored(0, 4, 9, 1).join();
            assertEquals(
                    List.of("onet", "wo", ""),
                    parts.stream().map(part -> new String(part, UTF_8)).toList());
            assertEquals(
                    ErrorKind.INVALID_INPUT,
                    failure(() -> file.readVectored(0, new int[OpenFile.MAX_PARTS + 1])));
            assertEquals(ErrorKind.INVALID_INPUT, failure(() -> file.writeVectored(0)));
            assertEquals(ErrorKind.INVALID_INPUT, failure(() -> file.readVectored(0, 1, -1)));

            assertEquals(Optional.empty(), file.directAlignment());
            if (engine.supports("CopyFileRange")) {
                assertEquals(3, file.copyRange(10, file, 0, 3).join());
            } else {
                assertEquals(ErrorKind.UNSUPPORTED, failure(() -> file.copyRange(10, file, 0, 3)));
            }
            assertEquals(3, file.transfer(10, file, 0, 3).join());
        }
    }

    @Test
    void sockets() {
        InetAddress loopback = InetAddress.ofLiteral("::1");
        try (Engine engine = new Engine();
                Socket listener =
                        engine.socket(
                                        Address.Family.IPV6,
                                        SocketKind.STREAM,
                                        SocketOption.REUSE_ADDRESS,
                                        SocketOption.IPV6_ONLY)
                                .join();
                Socket client = engine.socket(Address.Family.IPV6, SocketKind.STREAM).join()) {
            done(() -> listener.bind(Address.of(loopback, 0)));
            done(() -> listener.listen(8));
            assertEquals(
                    ErrorKind.NOT_CONNECTED,
                    assertThrows(CharonException.class, client::peerAddress).kind());
            done(() -> client.connect(listener.localAddress()));
            byte[] hello = "hello".getBytes(UTF_8);
            try (Socket server = listener.accept().join()) {
                assertEquals(client.localAddress(), server.peerAddress());
                Operation<Integer> sent =
                        engine.supports("Send") ? client.send(hello) : client.file().write(hello);
                assertEquals(5, sent.join());
                if (engine.supports("PollReady")) {
                    assertTrue(server.file().poll(Readiness.READ).join().contains(Readiness.READ));
                }
                assertArrayEquals(hello, server.receive(100).join());
                done(() -> client.shutdown(Direction.SEND));
                assertEquals(0, server.receive(100).join().length);
            }
            Operation<Socket> waiting = listener.accept();
            boolean _ = waiting.cancel(true);
            assertEquals(ErrorKind.CANCELED, failure(() -> waiting));
            assertEquals(
                    ErrorKind.INVALID_INPUT,
                    failure(() -> client.connect(new Address.Unix("a".repeat(109)))));
            assertEquals(
                    ErrorKind.INVALID_INPUT, failure(() -> client.connect(new Address.Unnamed())));
            if (System.getProperty("os.name").equals("Linux")) {
                byte pid = (byte) ProcessHandle.current().pid();
                Address name = new Address.UnixAbstract(new byte[] {-1, 1, pid});
                try (Socket named =
                        engine.socket(Address.Family.UNIX_ABSTRACT, SocketKind.STREAM).join()) {
                    done(() -> named.bind(name));
                    assertEquals(name, named.localAddress());
                }
            }
        }
    }

    @Test
    void filesAndSocketsArrive() throws IOException {
        assumeFalse(System.getProperty("os.name").startsWith("Windows"));
        // A relative path, because the system limits its length.
        Path path = Path.of("passing.socket");
        boolean _ = Files.deleteIfExists(path);
        Address address = new Address.Unix(path.toString());
        Engine.Config config =
                new Engine.Config()
                        .with(Quirk.RECV_HANDLES_LATE_CLOEXEC, Quirk.UNIX_PATH_CONNECT_MAY_BLOCK);
        try (Engine engine = new Engine(config);
                Socket listener = engine.socket(Address.Family.UNIX, SocketKind.STREAM).join();
                Socket client = engine.socket(Address.Family.UNIX, SocketKind.STREAM).join()) {
            done(() -> listener.bind(address));
            done(() -> listener.listen(1));
            done(() -> client.connect(address));
            Files.delete(path);
            Socket server = listener.accept().join();
            Pipe pipe = engine.pipe().join();
            done(() -> client.sendFiles((byte) -56, List.of(pipe.writer(), client.file())));
            pipe.writer().close();
            ReceivedFiles received = requireNonNull(server.receiveFiles(16).join());
            assertEquals(-56, received.marker());
            assertEquals(2, received.files().size());
            byte[] hello = "hello".getBytes(UTF_8);
            assertEquals(5, received.files().getFirst().write(hello).join());
            received.files().getFirst().close();
            assertArrayEquals(hello, pipe.reader().read(9).join());
            assertEquals(0, pipe.reader().read(9).join().length);
            done(() -> received.files().getLast().socket().shutdown(Direction.SEND));
            received.close();
            assertNull(server.receiveFiles(1).join());

            done(() -> server.sendFiles((byte) 0, List.of(client.file(), client.file())));
            assertEquals(ErrorKind.LIMIT_REACHED, failure(() -> client.receiveFiles(1)));
            // A result that comes too late is closed.
            Pipe late = engine.pipe().join();
            Operation<@Nullable ReceivedFiles> receiving = client.receiveFiles(1);
            assertTrue(receiving.complete(null));
            done(() -> server.sendFiles((byte) 0, List.of(late.writer())));
            late.writer().close();
            assertEquals(0, late.reader().read(1).join().length);
            assertEquals(ErrorKind.INVALID_INPUT, failure(() -> client.receiveFiles(17)));
            assertEquals(
                    ErrorKind.INVALID_INPUT, failure(() -> client.sendFiles((byte) 0, List.of())));
        }
    }

    @Test
    void datagramDetails() {
        boolean linux = System.getProperty("os.name").equals("Linux");
        InetAddress home = InetAddress.ofLiteral("127.0.0.1");
        SocketSetting ttl = SocketSetting.of(StreamOption.TTL, 9);
        SocketSetting reports = SocketSetting.of(StreamOption.TRANSMIT_REPORTS, 1);
        try (Engine engine = new Engine();
                Socket receiver =
                        setSocket(
                                engine,
                                SocketKind.DATAGRAM,
                                SocketSetting.of(StreamOption.REPORT_HOP_LIMIT, 1),
                                SocketSetting.of(StreamOption.REPORT_TRAFFIC_CLASS, 1),
                                SocketSetting.of(StreamOption.REPORT_TIMESTAMP, 1),
                                SocketSetting.of(StreamOption.REPORT_DESTINATION, 1));
                Socket sender =
                        linux
                                ? setSocket(engine, SocketKind.DATAGRAM, ttl, reports)
                                : setSocket(engine, SocketKind.DATAGRAM, ttl)) {
            done(() -> receiver.bind(Address.of(home, 0)));
            byte[] hello = "hello".getBytes(UTF_8);
            Address own = receiver.localAddress();
            done(() -> sender.sendMessage(hello, own, SendDetails.NONE.withSource(home)));
            Datagram message = receiver.receiveDatagram(9).join();
            assertArrayEquals(hello, message.data());
            DatagramDetails details = message.details();
            assertEquals(OptionalInt.of(9), details.hopLimit());
            assertEquals(OptionalInt.of(0), details.trafficClass());
            assertEquals(home, details.destination());
            assertEquals(0, details.segmentSize());
            Instant start = Instant.ofEpochSecond(1_700_000_000);
            assertTrue(requireNonNull(details.timestamp()).isAfter(start));
            if (linux) {
                TransmitReport report = requireNonNull(sender.receiveTransmitReport().join());
                assertEquals(0, report.id());
                assertTrue(report.time().isAfter(start));
            } else {
                assertEquals(ErrorKind.UNSUPPORTED, failure(sender::receiveTransmitReport));
            }
            SendDetails wrong = SendDetails.NONE.withNetworkInterface(1);
            assertEquals(
                    ErrorKind.INVALID_INPUT,
                    failure(() -> sender.sendMessage(new byte[0], null, wrong)));
        }
    }

    @Test
    void zeroCopySends() {
        Engine.Config config = new Engine.Config().with(Quirk.COPY_ZERO_COPY_SEND);
        try (Engine engine = new Engine(config);
                Socket socket = engine.socket(Address.Family.IPV4, SocketKind.DATAGRAM).join()) {
            done(() -> socket.bind(Address.of(InetAddress.ofLiteral("127.0.0.1"), 0)));
            Address own = socket.localAddress();
            byte[] hello = "hello".getBytes(UTF_8);
            done(() -> socket.sendDatagramZeroCopy(hello, own));
            assertArrayEquals(hello, socket.receiveDatagram(9).join().data());
            done(() -> socket.connect(own));
            done(() -> socket.sendDatagramZeroCopy(hello));
            assertArrayEquals(hello, socket.receiveDatagram(9).join().data());
            assertEquals(5, socket.sendZeroCopy(hello).join());
            assertArrayEquals(hello, socket.receiveDatagram(9).join().data());
        }
    }

    @Test
    void datagramsNamesAndOptions() {
        Engine.Config config = new Engine.Config().with(Quirk.DNS_MAY_BLOCK);
        try (Engine engine = new Engine(config);
                Socket stream = engine.socket(Address.Family.IPV4, SocketKind.STREAM).join();
                Socket socket = engine.socket(Address.Family.IPV4, SocketKind.DATAGRAM).join()) {
            Address any = engine.resolve("127.0.0.1", 0).join().getFirst();
            assertEquals(Address.of(InetAddress.ofLiteral("127.0.0.1"), 0), any);
            assertEquals(
                    ErrorKind.INVALID_INPUT,
                    failure(() -> engine.resolve("a", 0, Address.Family.UNIX)));

            done(() -> stream.setOption(StreamOption.TTL, 9));
            done(() -> stream.setOption(StreamOption.RECEIVE_LOW, 2));
            assertEquals(
                    ErrorKind.INVALID_INPUT,
                    failure(() -> stream.setOption(NameOption.CONGESTION, "")));
            if (System.getProperty("os.name").equals("Linux")) {
                done(() -> stream.setOption(NameOption.CONGESTION, "cubic"));
            } else {
                assertEquals(
                        ErrorKind.UNSUPPORTED,
                        failure(() -> stream.setOption(NameOption.TCP_STACK, "freebsd")));
            }
            done(() -> stream.setOption(StreamOption.LINGER, StreamOption.LINGER_OFF));
            assertEquals(
                    ErrorKind.INVALID_INPUT,
                    failure(() -> stream.setOption(StreamOption.TTL, 256)));

            SocketSetting probes = SocketSetting.of(StreamOption.KEEP_ALIVE_COUNT, 4);
            SocketSetting noDelay = SocketSetting.of(StreamOption.NO_DELAY, 1);
            setSocket(engine, SocketKind.STREAM, probes, noDelay).close();
            SocketSetting device = SocketSetting.of(NameOption.DEVICE, "lo");
            if (System.getProperty("os.name").equals("Linux")) {
                setSocket(engine, SocketKind.STREAM, device).close();
            } else {
                assertEquals(
                        ErrorKind.UNSUPPORTED,
                        failure(() ->
                                engine.socket(
                                        Address.Family.IPV4, SocketKind.STREAM, List.of(device))));
            }
            InetAddress ordinary = InetAddress.ofLiteral("10.1.2.3");
            List<List<SocketSetting>> refused =
                    List.of(
                            List.of(probes, probes),
                            List.of(SocketSetting.of(StreamOption.MULTICAST_TTL, 256)),
                            List.of(SocketSetting.of(NameOption.DEVICE, "")),
                            List.of(SocketSetting.multicastGroup(ordinary, 0)));
            for (List<SocketSetting> wrong : refused) {
                assertEquals(
                        ErrorKind.INVALID_INPUT,
                        failure(() ->
                                engine.socket(Address.Family.IPV4, SocketKind.STREAM, wrong)));
            }
            InetAddress group = InetAddress.ofLiteral("239.1.2.3");
            setSocket(engine, SocketKind.DATAGRAM, SocketSetting.multicastGroup(group, 0x7f000001))
                    .close();

            done(() -> socket.bind(any));
            Address own = socket.localAddress();
            done(() -> socket.sendDatagram("hello".getBytes(UTF_8), own));
            Datagram got = socket.receiveDatagram(2).join();
            assertArrayEquals("he".getBytes(UTF_8), got.data());
            assertEquals(own, got.sender());
            assertTrue(got.truncated());
            done(() -> socket.connect(own));
            done(() -> socket.sendDatagram(new byte[0]));
            assertEquals(0, socket.receiveDatagram(2).join().data().length);
        }
    }

    @Test
    void pipes() {
        Engine.Config config = new Engine.Config(4, 1).with(Quirk.POOL_MAY_WAIT);
        try (Engine engine = new Engine(config)) {
            for (int turn = 0; turn < 200; turn++) {
                Operation<Pipe> operation = engine.pipe();
                if (turn % 2 == 0) {
                    boolean _ = operation.cancel(true);
                } else {
                    boolean _ = operation.completeExceptionally(new TimeoutException());
                }
                try {
                    operation.join().close();
                } catch (CompletionException dropped) {
                    // Canceled, or completed by this test.
                }
                // The places are free once the completion was delivered.
                while (failure(() -> engine.sleep(java.time.Duration.ZERO)) == ErrorKind.BUSY) {
                    Thread.onSpinWait();
                }
            }
            try (Pipe one = engine.pipe().join();
                    Pipe two = engine.pipe().join()) {
                assertEquals(ErrorKind.BUSY, failure(engine::pipe));
                assertEquals(4, one.writer().write("pipe".getBytes(UTF_8)).join());
                Supplier<Operation<Integer>> tee = () -> two.writer().tee(one.reader(), 100);
                if (engine.supports("Splice")) {
                    assertEquals(4, tee.get().join());
                    long current = OpenFile.CURRENT_POSITION;
                    assertEquals(
                            4, two.writer().splice(current, one.reader(), current, 100).join());
                    assertArrayEquals("pipepipe".getBytes(UTF_8), two.reader().read(100).join());
                } else {
                    assertEquals(ErrorKind.UNSUPPORTED, failure(tee));
                    assertArrayEquals("pipe".getBytes(UTF_8), one.reader().read(100).join());
                }
                // Closing the pipe passes over this end.
                one.writer().close();
            }
        }
    }

    @Test
    void aFailedTransferTellsWhatIsLost(@TempDir Path base) throws IOException {
        Path path = Files.createFile(base.resolve("file"));
        try (Engine engine = new Engine(new Engine.Config().with(Quirk.POOL_MAY_WAIT));
                OpenFile file = engine.open(path, OpenMode.READ);
                Pipe pipe = engine.pipe().join()) {
            assertEquals(4, pipe.writer().write("gone".getBytes(UTF_8)).join());
            Operation<Integer> moving =
                    file.transfer(0, pipe.reader(), OpenFile.CURRENT_POSITION, 4);
            CompletionException failed = assertThrows(CompletionException.class, moving::join);
            CharonException failure = assertInstanceOf(CharonException.class, failed.getCause());
            assertEquals(0, failure.transferred());
            // A system that moves the bytes itself refuses before it takes them.
            if (failure.effect() == Effect.NONE) {
                assertEquals(0, failure.lost());
                assertArrayEquals("gone".getBytes(UTF_8), pipe.reader().read(9).join());
            } else {
                assertEquals(Effect.PARTIAL_LOSS, failure.effect());
                assertEquals(4, failure.lost());
            }
        }
    }

    @Test
    void anOpenThatNobodyTakesGivesItsPlaceBack(@TempDir Path base) {
        Location place = Location.of(base);
        try (Engine engine = new Engine(new Engine.Config(1, 1))) {
            for (int turn = 0; turn < 200; turn++) {
                Operation<OpenFile> operation = engine.openAt(place, OpenMode.READ);
                if (turn % 2 == 0) {
                    boolean _ = operation.cancel(true);
                } else {
                    boolean _ = operation.completeExceptionally(new TimeoutException());
                }
                try {
                    operation.join().close();
                } catch (CompletionException dropped) {
                    // Canceled, or completed by this test.
                }
                // The place is free once the completion was delivered.
                while (failure(() -> engine.sleep(java.time.Duration.ZERO)) == ErrorKind.BUSY) {
                    Thread.onSpinWait();
                }
            }
            OpenFile file = engine.openAt(place, OpenMode.READ).join();
            assertEquals(
                    ErrorKind.BUSY,
                    assertThrows(CharonException.class, () -> engine.open(base, OpenMode.READ))
                            .kind());
            file.close();
        }
    }
}
