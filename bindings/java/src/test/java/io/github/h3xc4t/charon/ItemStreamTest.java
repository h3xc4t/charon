package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import static java.nio.charset.StandardCharsets.UTF_8;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class ItemStreamTest {
    private static Engine engine() {
        return new Engine(new Engine.Config().withStreams(8, 1024));
    }

    private static Socket listen(Engine engine) {
        Socket listener =
                engine.socket(Address.Family.IPV4, SocketKind.STREAM, SocketOption.REUSE_ADDRESS)
                        .join();
        var _ = listener.bind(new Address.Ip(
                                        new InetSocketAddress(
                                                InetAddress.ofLiteral("127.0.0.1"), 0))).join();
        var _ = listener.listen(64).join();
        return listener;
    }

    private static Socket connect(Engine engine, Socket listener) {
        Socket client = engine.socket(Address.Family.IPV4, SocketKind.STREAM).join();
        var _ = client.connect(listener.localAddress()).join();
        return client;
    }

    private static <T> T some(@Nullable T value) {
        if (value == null) {
            throw new AssertionError("the end");
        }
        return value;
    }

    private static ErrorKind failure(CompletableFuture<?> future) {
        CompletionException thrown = assertThrows(CompletionException.class, future::join);
        return assertInstanceOf(CharonException.class, thrown.getCause()).kind();
    }

    @Test
    void allItemsInOrder() {
        try (Engine engine = engine();
                Socket listener = listen(engine)) {
            // More than wait for the program.
            List<Socket> clients = new ArrayList<>();
            List<Socket> servers = new ArrayList<>();
            try (ItemStream<Socket> connections = listener.acceptStream()) {
                for (int count = 0; count < 40; count++) {
                    var _ = clients.add(connect(engine, listener));
                }
                while (servers.size() < clients.size()) {
                    var _ = servers.add(some(connections.next().join()));
                }
                // A future that its owner ended loses no item.
                CompletableFuture<@Nullable Socket> late =
                        connections.next().completeOnTimeout(null, 1, TimeUnit.MILLISECONDS);
                assertNull(late.join());
                CompletableFuture<@Nullable Socket> waiting = connections.next();
                var _ = clients.add(connect(engine, listener));
                var _ = servers.add(some(waiting.join()));
                CompletableFuture<@Nullable Socket> last = connections.next();
                var _ = connections.closeAsync().join();
                assertNull(last.join());
                assertNull(connections.next().join());
            }

            byte[] sent = new byte[200_000];
            for (int index = 0; index < sent.length; index++) {
                sent[index] = (byte) (index % 251);
            }
            Socket client = clients.getLast();
            CompletableFuture<Void> writing =
                    CompletableFuture.runAsync(
                            () -> {
                                int done = 0;
                                while (done < sent.length) {
                                    byte[] rest =
                                            Arrays.copyOfRange(sent, done, sent.length);
                                    done += client.file().write(rest).join();
                                }
                                client.close();
                            });
            ByteArrayOutputStream received = new ByteArrayOutputStream();
            try (ItemStream<byte[]> parts = servers.getLast().receiveStream()) {
                for (byte[] part; (part = parts.next().join()) != null; ) {
                    received.writeBytes(part);
                    if (received.size() % 5 == 0) {
                        Thread.sleep(1);
                    }
                }
            } catch (InterruptedException interrupted) {
                throw new AssertionError(interrupted);
            }
            var _ = writing.join();
            assertArrayEquals(sent, received.toByteArray());
            // Nothing uses it any more.
            servers.getLast().close();
        }
    }

    @Test
    void aStreamClosesWhatNobodyTakes() {
        try (Engine engine = new Engine()) {
            Socket listener = listen(engine);
            assertEquals(
                    ErrorKind.INVALID_INPUT,
                    assertThrows(CharonException.class, listener::receiveStream).kind());
            List<Socket> clients = new ArrayList<>();
            try (ItemStream<Socket> _ = listener.acceptStream()) {
                for (int count = 0; count < 4; count++) {
                    var _ = clients.add(connect(engine, listener));
                }
            }
            // Connections that the system still has are closed with the listener.
            listener.close();
            for (Socket client : clients) {
                byte[] end = client.receive(1).exceptionally(_ -> new byte[0]).join();
                assertEquals(0, end.length);
            }
        }
    }

    @Test
    void pipesAndTheEndOfTheEngine() {
        Engine engine = engine();
        Pipe pipe = engine.pipe().join();
        assertEquals(4, pipe.writer().write("pipe".getBytes(UTF_8)).join());
        ItemStream<byte[]> parts = pipe.reader().readStream();
        assertArrayEquals("pipe".getBytes(UTF_8), parts.next().join());
        CompletableFuture<byte @Nullable []> waiting = parts.next();
        engine.close();
        assertEquals(ErrorKind.CANCELED, failure(waiting));
        assertNull(parts.next().join());
        parts.close();
    }
}
