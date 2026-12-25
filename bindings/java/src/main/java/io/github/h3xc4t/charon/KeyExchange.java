package io.github.h3xc4t.charon;

/** A way to agree on a secret. */
public enum KeyExchange {
    /** X25519. */
    X25519(0x601),
    /** ECDH on P-256. The key of the other side is an uncompressed point. */
    ECDH_P256(0x602),
    /** ECDH on P-384. The key of the other side is an uncompressed point. */
    ECDH_P384(0x603),
    /** ML-KEM-768. The key is the seed of 64 bytes, and {@code data} the encapsulated secret. */
    ML_KEM_768(0x604);

    final int number;

    KeyExchange(int number) {
        this.number = number;
    }
}
