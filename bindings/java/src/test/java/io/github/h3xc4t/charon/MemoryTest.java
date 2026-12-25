package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import static java.nio.charset.StandardCharsets.UTF_8;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class MemoryTest {
    private static void refused(Executable call) {
        CharonException error = assertThrows(CharonException.class, call);
        assertEquals(ErrorKind.INVALID_INPUT, error.kind());
    }

    @Test
    void granulesHoldMemoryAndFiles(@TempDir Path base) {
        int size = 65536;
        byte[] data = "memory".getBytes(UTF_8);
        Engine.Config config =
                new Engine.Config()
                        .with(
                                Quirk.LAZY_COMMIT,
                                Quirk.DECOMMIT_MAY_LOSE_GRANULES,
                                Quirk.MAP_MAY_LOSE_GRANULES);
        try (Engine engine = new Engine(config)) {
            refused(() -> engine.reserve(3, 1));
            Memory memory = engine.reserve(size, 2);
            refused(() -> memory.write(0, data));
            var _ = memory.commit(0, 2).join();
            assertEquals(6, memory.write(0, data).join());
            var _ = memory.advise(0, MemoryAdvice.WILL_NEED).join();

            Path path = base.resolve("file");
            OpenFile file = engine.open(path, OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE);
            assertEquals(6, memory.writeFile(0, 6, file, 0).join());
            assertEquals(6, memory.readFile(1, file, 0).join());
            assertArrayEquals(data, memory.read(1, 6).join());

            var _ = file.truncate(size).join();
            Memory mapped = engine.reserveFiles(size, 1);
            var _ = mapped.map(file, 0, 0, 1).join();
            refused(() -> mapped.read(0, 6));
            assertEquals(6, mapped.writeFile(0, 6, file, size).join());
            var _ = mapped.unmap(0, 1).join();
            assertArrayEquals(data, file.read(9, size).join());
            file.close();

            var _ = memory.decommit(0, 2).join();
            refused(() -> memory.read(0, 1));
        }
    }
}
