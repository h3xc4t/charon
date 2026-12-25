package io.github.h3xc4t.charon;

/** What seals data for the owner of a key: HPKE with a key exchange and a cipher. */
public enum SealSuite {
    /** HPKE with X25519, HKDF-SHA256 and AES-128-GCM. */
    X25519_AES_128_GCM(0x701),
    /** HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305. */
    X25519_CHACHA20_POLY1305(0x702),
    /** HPKE with P-256, HKDF-SHA256 and AES-128-GCM. */
    P256_AES_128_GCM(0x703),
    /** HPKE with P-384, HKDF-SHA384 and AES-256-GCM. */
    P384_AES_256_GCM(0x704),
    /** HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM. */
    ML_KEM_768_AES_128_GCM(0x705);

    final int number;

    SealSuite(int number) {
        this.number = number;
    }
}
