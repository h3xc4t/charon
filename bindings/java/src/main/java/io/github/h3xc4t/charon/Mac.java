package io.github.h3xc4t.charon;

/** A message authentication code. */
public enum Mac {
    /** HMAC with SHA-256. */
    HMAC_SHA_256(0x301),
    /** HMAC with SHA-384. */
    HMAC_SHA_384(0x302),
    /** HMAC with SHA-512. */
    HMAC_SHA_512(0x303),
    /** HMAC with SHA3-256. */
    HMAC_SHA3_256(0x304),
    /** HMAC with SHA3-512. */
    HMAC_SHA3_512(0x305),
    /** BLAKE2b with a key of 1 to 64 bytes. */
    BLAKE2B_MAC(0x306),
    /** BLAKE2s with a key of 1 to 32 bytes. */
    BLAKE2S_MAC(0x307),
    /** BLAKE3 with a key of 32 bytes. */
    BLAKE3_KEYED(0x308);

    final int number;

    Mac(int number) {
        this.number = number;
    }
}
