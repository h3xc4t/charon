package io.github.h3xc4t.charon;

/** A signature scheme. */
public enum SignatureScheme {
    /** Ed25519. */
    ED25519(0x501),
    /** ECDSA on P-256 with SHA-256. */
    ECDSA_P256_SHA_256(0x502),
    /** ECDSA on P-256 with SHA-384, only to verify. */
    ECDSA_P256_SHA_384(0x503),
    /** ECDSA on P-384 with SHA-256, only to verify. */
    ECDSA_P384_SHA_256(0x504),
    /** ECDSA on P-384 with SHA-384. */
    ECDSA_P384_SHA_384(0x505),
    /** RSA-PSS with SHA-256. */
    RSA_PSS_SHA_256(0x506),
    /** RSA-PSS with SHA-384. */
    RSA_PSS_SHA_384(0x507),
    /** RSA-PSS with SHA-512. */
    RSA_PSS_SHA_512(0x508),
    /** RSA of PKCS #1 1.5 with SHA-256, only to verify. */
    RSA_PKCS1_SHA_256(0x509),
    /** RSA of PKCS #1 1.5 with SHA-384, only to verify. */
    RSA_PKCS1_SHA_384(0x50a),
    /** RSA of PKCS #1 1.5 with SHA-512, only to verify. */
    RSA_PKCS1_SHA_512(0x50b);

    final int number;

    SignatureScheme(int number) {
        this.number = number;
    }
}
