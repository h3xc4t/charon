package io.github.h3xc4t.charon;

/** A key for signatures. */
public final class SignatureKey {
    final byte[] bytes;
    final boolean der;

    private SignatureKey(byte[] bytes, boolean der) {
        this.bytes = bytes.clone();
        this.der = der;
    }

    /** A key as its scheme has it. */
    public static SignatureKey raw(byte[] bytes) {
        return new SignatureKey(bytes, false);
    }

    /** A DER record: PKCS #8 for a secret key, SPKI for a public one. RSA needs one. */
    public static SignatureKey der(byte[] bytes) {
        return new SignatureKey(bytes, true);
    }
}
