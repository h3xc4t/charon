package io.github.h3xc4t.charon;

/** A cipher that encrypts and authenticates. */
public enum Cipher {
    /** AES-128-GCM. */
    AES_128_GCM(0x101),
    /** AES-256-GCM. */
    AES_256_GCM(0x102),
    /** ChaCha20-Poly1305. */
    CHACHA20_POLY1305(0x103),
    /** XChaCha20-Poly1305, whose nonce has 24 bytes. */
    XCHACHA20_POLY1305(0x104),
    /** AES-128-GCM-SIV. */
    AES_128_GCM_SIV(0x105),
    /** AES-256-GCM-SIV. */
    AES_256_GCM_SIV(0x106);

    final int number;

    Cipher(int number) {
        this.number = number;
    }
}
