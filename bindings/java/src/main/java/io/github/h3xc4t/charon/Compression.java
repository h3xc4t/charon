package io.github.h3xc4t.charon;

/** A compressed format. */
public enum Compression {
    /** Zstandard. */
    ZSTD(0x801),
    /** LZ4 without a frame. */
    LZ4_BLOCK(0x802),
    /** LZ4 with a frame. */
    LZ4_FRAME(0x803),
    /** DEFLATE without a header. */
    DEFLATE(0x804),
    /** gzip. */
    GZIP(0x805),
    /** zlib. */
    ZLIB(0x806),
    /** Brotli. */
    BROTLI(0x807);

    final int number;

    Compression(int number) {
        this.number = number;
    }
}
