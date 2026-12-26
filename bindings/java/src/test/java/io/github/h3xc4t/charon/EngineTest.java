package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import static java.nio.charset.StandardCharsets.UTF_8;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class EngineTest {
    private static final Duration HOUR = Duration.ofHours(1);

    private static void refused(ErrorKind kind, Executable call) {
        assertEquals(kind, assertThrows(CharonException.class, call).kind());
    }

    private static CharonException failure(CompletableFuture<?> operation) {
        CompletionException thrown = assertThrows(CompletionException.class, operation::join);
        return assertInstanceOf(CharonException.class, thrown.getCause());
    }

    @Test
    void files(@TempDir Path directory) {
        Path path = directory.resolve("file");
        try (Engine engine = new Engine()) {
            assertTrue(engine.supports("Read"));
            refused(ErrorKind.NOT_FOUND, () -> engine.supports("read"));
            CharonException missing =
                    assertThrows(CharonException.class, () -> engine.open(path, OpenMode.READ));
            assertEquals(ErrorKind.NOT_FOUND, missing.kind());
            assertNotEquals(0, missing.osCode());
            OpenFile file =
                    engine.open(
                            path,
                            OpenMode.READ,
                            OpenMode.WRITE,
                            OpenMode.CREATE,
                            OpenMode.EXCLUSIVE);
            assertEquals(14, file.write("carried across".getBytes(UTF_8), 0).join());
            assertArrayEquals("across".getBytes(UTF_8), file.read(100, 8).join());
            assertEquals(0, file.read(100, 1000).join().length);
            assertEquals(0, file.write(new byte[0], 0).join());
            refused(ErrorKind.INVALID_INPUT, () -> file.read(1, -1));
            refused(ErrorKind.INVALID_INPUT, () -> file.read(-1, 0));
            file.close();
            refused(ErrorKind.BAD_DESCRIPTOR, () -> file.read(1, 0));
        }
    }

    @Test
    void settings() {
        Engine.Config config =
                new Engine.Config(
                        8,
                        1,
                        Set.of(Quirk.DNS_MAY_BLOCK, Quirk.POOL_MAY_WAIT),
                        Set.of(
                                Backend.LINUX_EPOLL,
                                Backend.DARWIN_KQUEUE,
                                Backend.BSD_KQUEUE,
                                Backend.WIN_IOCP),
                        8,
                        2,
                        Duration.ofNanos(1),
                        Duration.ofSeconds(1),
                        0,
                        0);
        try (Engine engine = new Engine(config)) {
            // Only the workers and io_uring can open a file.
            refused(
                    ErrorKind.UNSUPPORTED,
                    () -> engine.openAt(Location.of(Path.of(".")), OpenMode.READ));
        }
    }

    @Test
    void cancel() {
        try (Engine engine = new Engine(new Engine.Config(1, 1))) {
            Operation<@Nullable Void> operation = engine.sleep(HOUR);
            refused(ErrorKind.BUSY, () -> engine.sleep(HOUR));
            assertFalse(operation.cancel(true));
            CharonException failure = failure(operation);
            assertEquals(ErrorKind.CANCELED, failure.kind());
            assertEquals(Effect.NONE, failure.effect());
            assertFalse(operation.cancel(true));
        }
    }

    @Test
    void cancelRacesWithTheEnd() {
        try (Engine engine = new Engine(new Engine.Config(1, 1))) {
            for (int turn = 0; turn < 200; turn++) {
                Operation<@Nullable Void> sleeping = engine.sleep(Duration.ofNanos(turn * 1000L));
                assertFalse(sleeping.cancel(true));
                sleeping.exceptionally(error -> null).join();
                if (sleeping.isCompletedExceptionally()) {
                    assertEquals(ErrorKind.CANCELED, failure(sleeping).kind());
                }
                // Its place is free again.
                engine.sleep(Duration.ZERO).join();
            }
        }
    }

    @Test
    void closeEndsWhatRuns() {
        Engine engine = new Engine();
        Operation<@Nullable Void> operation = engine.sleep(HOUR);
        engine.close();
        assertTrue(operation.isDone());
        assertEquals(ErrorKind.CANCELED, failure(operation).kind());
        engine.close();
        refused(ErrorKind.CLOSED, () -> engine.sleep(HOUR));
        refused(ErrorKind.CLOSED, () -> engine.supports("Read"));
    }

    @Test
    void anActionMayCloseTheEngine() {
        Engine engine = new Engine();
        engine.sleep(Duration.ofMillis(5)).thenRun(engine::close).join();
        engine.close();
        refused(ErrorKind.CLOSED, () -> engine.sleep(HOUR));
    }

    @Test
    void closeKeepsAnInterrupt() {
        Engine engine = new Engine();
        Thread.currentThread().interrupt();
        engine.close();
        assertTrue(Thread.interrupted());
    }

    @Test
    void durations() {
        try (Engine engine = new Engine()) {
            var _ = engine.sleep(Duration.ofSeconds(-5)).join();
            Operation<@Nullable Void> longest = engine.sleep(Duration.ofSeconds(Long.MAX_VALUE));
            long start = System.nanoTime();
            var _ = engine.sleep(Duration.ofMillis(20)).join();
            assertTrue(System.nanoTime() - start >= TimeUnit.MILLISECONDS.toNanos(20));
            assertFalse(longest.isDone());
        }
    }

    @Test
    void manyThreadsWhileItCloses() throws Exception {
        for (int turn = 0; turn < 20; turn++) {
            Engine engine = new Engine();
            List<Future<Integer>> workers = new ArrayList<>();
            try (var threads = Executors.newVirtualThreadPerTaskExecutor()) {
                for (int worker = 0; worker < 16; worker++) {
                    var _ = workers.add(threads.submit(() -> sleepUntilClosed(engine)));
                }
                engine.sleep(Duration.ofMillis(5)).join();
                engine.close();
            }
            for (Future<Integer> worker : workers) {
                assertTrue(worker.get() >= 0);
            }
        }
    }

    private static int sleepUntilClosed(Engine engine) {
        int count = 0;
        while (true) {
            try {
                engine.sleep(Duration.ofNanos(1000)).join();
                count++;
            } catch (CharonException refused) {
                // It still shuts down, or it has ended.
                assertTrue(
                        refused.kind() == ErrorKind.CANCELED || refused.kind() == ErrorKind.CLOSED);
                return count;
            } catch (CompletionException failed) {
                CharonException cause = assertInstanceOf(CharonException.class, failed.getCause());
                assertEquals(ErrorKind.CANCELED, cause.kind());
            }
        }
    }

    @Test
    void everyKindOfTheHeader() throws Exception {
        String header = Files.readString(Path.of(System.getProperty("charon.header", "")));
        var rows = Pattern.compile("#define CHARON_ERROR_(\\w+) (\\d+)").matcher(header);
        int count = 0;
        while (rows.find()) {
            if (!rows.group(1).equals("NONE")) {
                ErrorKind kind = ErrorKind.of(Integer.parseInt(rows.group(2)));
                assertEquals(rows.group(1), kind.name());
                count++;
            }
        }
        assertEquals(ErrorKind.values().length, count);
    }
}
