package io.github.h3xc4t.charon;

/** A checksum. */
public enum Checksum {
    /** CRC-32 of IEEE 802.3. */
    CRC32(0x901),
    /** CRC-32C. */
    CRC32C(0x902),
    /** Adler-32. */
    ADLER32(0x903),
    /** xxHash64. It takes a seed. */
    XXHASH64(0x904),
    /** XXH3 with 64 bits. It takes a seed. */
    XXH3_64(0x905);

    final int number;

    Checksum(int number) {
        this.number = number;
    }
}
