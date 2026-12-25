package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import static java.nio.charset.StandardCharsets.UTF_8;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.CompletionException;

/** The children are shells. */
@DisabledOnOs(OS.WINDOWS)
@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class ProcessTest {
    private static ErrorKind failure(Operation<?> operation) {
        CompletionException failed = assertThrows(CompletionException.class, operation::join);
        return assertInstanceOf(CharonException.class, failed.getCause()).kind();
    }

    @Test
    void childGetsItsCommand() throws IOException {
        try (Engine engine = new Engine()) {
            Pipe input = engine.pipe().join();
            Pipe output = engine.pipe().join();
            String script = "cat; echo \" $1 $2 $CHARON_TEST $PWD\"; exit 7";
            Child child =
                    engine.spawn(
                                    Command.of("/bin/sh", "-c", script, "sh", "", "two words")
                                            .withEnvironment(
                                                    Map.of(
                                                            "CHARON_TEST",
                                                            "a=b",
                                                            "PATH",
                                                            "/usr/bin:/bin"),
                                                    false)
                                            .withDirectory("/usr")
                                            .withFiles(
                                                    input.reader(),
                                                    output.writer(),
                                                    output.writer()))
                            .join();
            assertTrue(ProcessHandle.of(child.pid()).isPresent());
            assertEquals(5, input.writer().write("hello".getBytes(UTF_8)).join());
            input.close();
            ByteArrayOutputStream report = new ByteArrayOutputStream();
            while (true) {
                byte[] part = output.reader().read(4096).join();
                if (part.length == 0) {
                    break;
                }
                report.write(part);
            }
            assertEquals("hello  two words a=b /usr\n", report.toString(UTF_8));
            assertEquals(new Exit(7, 0), child.observe().join());
            assertEquals(new Exit(7, 0), child.await().join());
            assertEquals(
                    ErrorKind.BAD_DESCRIPTOR,
                    assertThrows(CharonException.class, child::kill).kind());
            output.close();
        }
    }

    @Test
    void childCanBeEndedAfterSomeTime() {
        try (Engine engine = new Engine();
                Pipe input = engine.pipe().join()) {
            Command command = Command.of("/bin/cat").withFiles(input.reader(), null, null);
            Child child = engine.spawn(command).join();
            Operation<Exit> waiting = child.await();
            assertEquals(
                    ErrorKind.BUSY, assertThrows(CharonException.class, child::release).kind());
            boolean _ = waiting.cancel(false);
            assertEquals(ErrorKind.CANCELED, failure(waiting));
            child.kill();
            assertEquals(new Exit(0, 9), child.await().join());
        }
    }

    @Test
    void refusals() {
        try (Engine engine = new Engine();
                Pipe input = engine.pipe().join()) {
            assertEquals(
                    ErrorKind.NOT_FOUND, failure(engine.spawn(Command.of("/no such program"))));
            Command cat = Command.of("/bin/cat");
            for (Command command :
                    new Command[] {
                        Command.of("/bin/cat", "\0"), cat.withEnvironment(Map.of("a=b", ""), true)
                    }) {
                assertEquals(
                        ErrorKind.INVALID_INPUT,
                        assertThrows(CharonException.class, () -> engine.spawn(command)).kind());
            }
            Child child = engine.spawn(cat.withFiles(input.reader(), null, null)).join();
            child.signal(Signal.TERMINATE);
            assertEquals(new Exit(0, 15), child.await().join());
        }
    }

    @Test
    void childThatNobodyTakesEnds() {
        try (Engine engine = new Engine();
                Pipe input = engine.pipe().join()) {
            Command command = Command.of("/bin/cat").withFiles(input.reader(), null, null);
            Operation<Child> start = engine.spawn(command);
            // It is only taken here if the program ran first.
            if (start.completeExceptionally(new IllegalStateException())) {
                while (ProcessHandle.current().children().findAny().isPresent()) {
                    Thread.onSpinWait();
                }
            } else {
                start.join().end();
            }
        }
    }
}
