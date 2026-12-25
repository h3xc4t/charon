package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.util.concurrent.CompletionException;

@Timeout(value = 20, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class WordsTest {
    @Test
    void aWakeEndsAWait() {
        Word word = new Word(-1);
        assertEquals(-1, word.getAndAdd(3));
        assertEquals(2, word.get());
        try (Engine engine = new Engine(new Engine.Config().with(Quirk.POOL_MAY_WAIT))) {
            CompletionException error =
                    assertThrows(CompletionException.class, () -> engine.waitWord(word, 7).join());
            assertEquals(
                    ErrorKind.WOULD_BLOCK,
                    assertInstanceOf(CharonException.class, error.getCause()).kind());
            var wait = engine.waitWord(word, 2);
            int woken = 0;
            // The wait begins at some time.
            while (woken == 0) {
                woken = engine.wakeWord(word, 5).join();
            }
            assertEquals(1, woken);
            var _ = wait.join();
        }
        word.set(9);
        assertEquals(9, word.get());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void otherSystemsHaveNoNamedPipes() {
        try (Engine engine = new Engine()) {
            CharonException error =
                    assertThrows(
                            CharonException.class,
                            () -> engine.pipeServer("\\\\.\\pipe\\charon-java", OpenMode.READ));
            assertEquals(ErrorKind.UNSUPPORTED, error.kind());
        }
    }
}
