package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;

@Timeout(value = 20, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class DevicesTest {
    private static OpenFile open(Engine engine, Path directory) {
        return engine.open(
                directory.resolve("file"), OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE);
    }

    private static ErrorKind failure(Supplier<Operation<?>> start) {
        RuntimeException error = assertThrows(RuntimeException.class, () -> start.get().join());
        Throwable cause = error instanceof CompletionException ? error.getCause() : error;
        return assertInstanceOf(CharonException.class, cause).kind();
    }

    @Test
    void aChangeEndsAWatch(@TempDir Path directory) {
        try (Engine engine = new Engine();
                OpenFile file = open(engine, directory)) {
            if (!engine.supports("WatchVnode")) {
                assertEquals(ErrorKind.UNSUPPORTED, failure(() -> file.watch(Change.WRITE)));
                return;
            }
            Operation<Set<Change>> watch = file.watch(Change.WRITE, Change.DELETE);
            var _ = file.write("new".getBytes(StandardCharsets.UTF_8), 0).join();
            assertEquals(Set.of(Change.WRITE), watch.join());
        }
    }

    @Test
    void aFileIsNoDevice(@TempDir Path directory) {
        try (Engine engine = new Engine();
                OpenFile file = open(engine, directory)) {
            List<Supplier<Operation<?>>> wrong =
                    List.of(
                            () -> file.configureSerial(new SerialSettings(9600)),
                            () -> file.discardSerial(SerialQueue.RECEIVED, SerialQueue.UNSENT),
                            () -> file.setExclusive(true),
                            file::drainSerial,
                            () -> file.waitSerial(LineEvent.CTS),
                            file::waitFence,
                            file::i2cFunctions,
                            () -> file.selectI2c(8),
                            () -> file.transferSmbus(SmbusTransfer.READ_BYTE, 1, 0));
            for (Supplier<Operation<?>> start : wrong) {
                var _ = failure(start);
            }
            SerialSettings odd = new SerialSettings(9600, 4, Parity.NONE, 1, FlowControl.NONE);
            List<Supplier<Operation<?>>> invalid =
                    List.of(
                            () -> file.configureSerial(odd),
                            () -> file.selectI2c(128),
                            () -> file.transferSmbus(SmbusTransfer.SEND_BYTE, 0, 256),
                            () -> file.transferSmbus(SmbusTransfer.READ_WORD, 1, 1));
            for (Supplier<Operation<?>> start : invalid) {
                assertEquals(ErrorKind.INVALID_INPUT, failure(start));
            }
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    void aTerminalIsConfigured() {
        try (Engine engine = new Engine(new Engine.Config().with(Quirk.POOL_MAY_WAIT));
                OpenFile file = engine.open(Path.of("/dev/ptmx"), OpenMode.READ, OpenMode.WRITE)) {
            var _ =
                    file.configureSerial(
                                    new SerialSettings(
                                            19200, 8, Parity.NONE, 2, FlowControl.SOFTWARE))
                            .join();
            var _ = file.discardSerial(SerialQueue.RECEIVED, SerialQueue.UNSENT).join();
            var _ = file.setExclusive(true).join();
            var _ = file.setExclusive(false).join();
            var _ = file.drainSerial().join();
        }
    }
}
