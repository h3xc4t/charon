package io.github.h3xc4t.charon;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletionException;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
final class ComputeTest {
    private static byte[] bytes(String text) {
        return text.equals("-") ? new byte[0] : HexFormat.of().parseHex(text);
    }

    /** A checksum gives its bytes, the highest first. */
    private static byte[] compute(Engine engine, String[] words) {
        String name = words[1];
        String suite = name.replace("HPKE_", "");
        long number = Long.parseUnsignedLong(words[3]);
        int count = (int) number;
        byte[] data = bytes(words[4]);
        byte[] key = bytes(words[5]);
        byte[] nonce = bytes(words[6]);
        byte[] associated = bytes(words[7]);
        byte[] info = bytes(words[8]);
        SignatureKey full = words[2].equals("1") ? SignatureKey.der(key) : SignatureKey.raw(key);
        return switch (words[0]) {
            case "encrypt" ->
                    engine.encrypt(Cipher.valueOf(name), key, nonce, data, associated).join();
            case "decrypt" ->
                    engine.decrypt(Cipher.valueOf(name), key, nonce, data, associated).join();
            case "hash" -> engine.hash(Hash.valueOf(name), data, count).join();
            case "mac" -> engine.mac(Mac.valueOf(name), key, data).join();
            case "derive_key" ->
                    engine.deriveKey(KeyDerivation.valueOf(name), key, nonce, info, count).join();
            case "sign" -> engine.sign(SignatureScheme.valueOf(name), full, data).join();
            case "exchange_key" -> engine.exchangeKey(KeyExchange.valueOf(name), key, data).join();
            case "seal" ->
                    engine.seal(SealSuite.valueOf(suite), key, data, info, associated).join();
            case "unseal" ->
                    engine.unseal(SealSuite.valueOf(suite), key, data, info, associated).join();
            case "compress" -> engine.compress(Compression.valueOf(name), data, count).join();
            case "decompress" -> engine.decompress(Compression.valueOf(name), data, count).join();
            case "verify" -> {
                var _ =
                        engine.verify(SignatureScheme.valueOf(name), full, data, bytes(words[9]))
                                .join();
                yield new byte[0];
            }
            case "checksum" ->
                    ByteBuffer.allocate(8)
                            .putLong(engine.checksum(Checksum.valueOf(name), data, number).join())
                            .array();
            default -> throw new AssertionError(words[0]);
        };
    }

    @Test
    void computationsGiveTheResultsOfOtherImplementations() throws IOException {
        List<String> lines =
                Files.readAllLines(Path.of(System.getProperty("charon.vectors"))).stream()
                        .filter(line -> !line.startsWith("#"))
                        .toList();
        assertTrue(lines.size() > 100);
        try (Engine engine = new Engine()) {
            for (String line : lines) {
                String[] words = line.split(" ", -1);
                String wanted = words[words.length - 1];
                String label = words[0] + " " + words[1];
                if (wanted.equals("!")) {
                    RuntimeException error =
                            assertThrows(
                                    RuntimeException.class, () -> compute(engine, words), label);
                    Throwable cause =
                            error instanceof CompletionException ? error.getCause() : error;
                    assertEquals(CharonException.class, cause == null ? null : cause.getClass());
                } else if (wanted.equals("?")) {
                    assertTrue(compute(engine, words).length > 0, label);
                } else {
                    assertArrayEquals(bytes(wanted), compute(engine, words), label);
                }
            }
        }
    }
}
