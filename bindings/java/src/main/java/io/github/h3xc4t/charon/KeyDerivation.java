package io.github.h3xc4t.charon;

/** A function that derives keys. */
public enum KeyDerivation {
    /** HKDF with SHA-256. */
    HKDF_SHA_256(0x401),
    /** HKDF with SHA-384. */
    HKDF_SHA_384(0x402),
    /** HKDF with SHA-512. */
    HKDF_SHA_512(0x403),
    /** BLAKE3 with a context in UTF-8 as {@code info}. */
    BLAKE3_DERIVE_KEY(0x404);

    final int number;

    KeyDerivation(int number) {
        this.number = number;
    }
}
