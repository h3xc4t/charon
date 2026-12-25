package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletionException;

@Timeout(value = 20, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class ChainsTest {
    private static final Duration HOUR = Duration.ofHours(1);

    @TempDir Path base;

    private record Two(Operation<?> first, Operation<?> second) {}

    private OpenFile open(Engine engine) {
        return engine.open(base.resolve("file"), OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE);
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static ErrorKind kind(Operation<?> operation) {
        CompletionException error = assertThrows(CompletionException.class, operation::join);
        return assertInstanceOf(CharonException.class, error.getCause()).kind();
    }

    @Test
    void aChainRunsInOrder() {
        try (Engine engine = new Engine();
                OpenFile file = open(engine)) {
            List<Operation<?>> before = new ArrayList<>();
            Operation<byte[]> read =
                    engine.chain(() -> {
                        boolean _ = before.add(file.write(bytes("first"), 0));
                        boolean _ = before.add(file.write(bytes("later"), 0));
                        boolean _ = before.add(file.sync());
                        return file.read(10, 0);
                    });
            assertArrayEquals(bytes("later"), read.join());
            assertEquals(5, before.get(0).join());
            assertEquals(5, before.get(1).join());
            var _ = before.get(2).join();
        }
    }

    @Test
    void aFailureEndsTheLaterOperations() throws IOException {
        try (Engine engine = new Engine();
                OpenFile file = open(engine);
                OpenFile reader = engine.open(base.resolve("file"), OpenMode.READ)) {
            Two two =
                    engine.chain(() ->
                            new Two(reader.write(bytes("no"), 0), file.write(bytes("no"), 0)));
            assertNotEquals(ErrorKind.CANCELED, kind(two.first));
            assertEquals(ErrorKind.CANCELED, kind(two.second));
            assertEquals(0, Files.size(base.resolve("file")));
        }
    }

    @Test
    void aRefusedChainStartsNothing() throws IOException {
        try (Engine engine = new Engine();
                OpenFile file = open(engine)) {
            List<Operation<?>> lost = new ArrayList<>();
            CharonException refused =
                    assertThrows(
                            CharonException.class,
                            () ->
                                    engine.chain(() -> {
                                        boolean _ = lost.add(file.write(bytes("no"), 0));
                                        return engine.pipe();
                                    }));
            assertEquals(ErrorKind.UNSUPPORTED, refused.kind());
            assertEquals(ErrorKind.UNSUPPORTED, kind(lost.get(0)));
            var _ =
                    assertThrows(
                            IllegalStateException.class,
                            () ->
                                    engine.chain(() -> {
                                        boolean _ = lost.add(file.write(bytes("no"), 0));
                                        throw new IllegalStateException();
                                    }));
            assertEquals(ErrorKind.CANCELED, kind(lost.get(1)));
            assertEquals(0, Files.size(base.resolve("file")));
            assertEquals(3, file.write(bytes("yes"), 0).join());
        }
    }

    @Test
    void anOperationOfAChainCanBeCanceled() {
        try (Engine engine = new Engine();
                OpenFile file = open(engine)) {
            Two two = engine.chain(() -> new Two(engine.sleep(HOUR), file.write(bytes("no"), 0)));
            boolean _ = two.first.cancel(true);
            assertEquals(ErrorKind.CANCELED, kind(two.first));
            assertEquals(ErrorKind.CANCELED, kind(two.second));
        }
    }

    @Test
    void aDeadlineBoundsOneOperation() {
        try (Engine engine = new Engine()) {
            if (!engine.supports("LinkTimeout")) {
                CharonException refused =
                        assertThrows(CharonException.class, () -> bounded(engine));
                assertEquals(ErrorKind.UNSUPPORTED, refused.kind());
                return;
            }
            Two two = bounded(engine);
            @Nullable Object _ = two.second.join();
            assertEquals(ErrorKind.CANCELED, kind(two.first));
        }
    }

    private static Two bounded(Engine engine) {
        return engine.chain(
                () -> new Two(engine.sleep(HOUR), engine.deadline(Duration.ofMillis(5))));
    }
}
