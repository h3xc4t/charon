package io.github.h3xc4t.charon;

/** A hash function. */
public enum Hash {
    /** SHA-256. */
    SHA_256(0x201),
    /** SHA-384. */
    SHA_384(0x202),
    /** SHA-512. */
    SHA_512(0x203),
    /** SHA3-256. */
    SHA3_256(0x204),
    /** SHA3-384. */
    SHA3_384(0x205),
    /** SHA3-512. */
    SHA3_512(0x206),
    /** BLAKE2b with 32 bytes. */
    BLAKE2B_256(0x207),
    /** BLAKE2b with 64 bytes. */
    BLAKE2B_512(0x208),
    /** BLAKE2s with 32 bytes. */
    BLAKE2S_256(0x209),
    /** BLAKE3 with 32 bytes. */
    BLAKE3(0x20a),
    /** BLAKE3 with 1 to 64 bytes, which {@code length} tells. */
    BLAKE3_XOF(0x20b),
    /** SHAKE128 with 1 to 64 bytes, which {@code length} tells. */
    SHAKE128(0x20c),
    /** SHAKE256 with 1 to 64 bytes, which {@code length} tells. */
    SHAKE256(0x20d);

    final int number;

    Hash(int number) {
        this.number = number;
    }
}
