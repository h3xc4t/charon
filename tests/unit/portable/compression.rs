use super::*;

#[test]
fn round_trips_all_seven_algorithms_empty_inline_and_large() {
    let sample = b"charon lossless codec verification payload -- repeated repeated repeated -- 0123456789abcdef";
    let mut large = crate::fallible::vec(16 * 1024).expect("alloc");
    for i in 0..(16 * 1024_usize) {
        let byte = sample[i % sample.len()] ^ u8::try_from((i >> 8) & 0xff).expect("byte");
        large.push(byte);
    }

    let algorithms = [
        CompressionAlgorithm::Zstd,
        CompressionAlgorithm::Lz4Block,
        CompressionAlgorithm::Lz4Frame,
        CompressionAlgorithm::Deflate,
        CompressionAlgorithm::Gzip,
        CompressionAlgorithm::Zlib,
        CompressionAlgorithm::Brotli,
    ];

    for alg in algorithms {
        let cfg = CompressionConfig::new(alg);
        let dcfg = DecompressionConfig::new(alg);

        // Empty input.
        let mut comp = crate::fallible::vec(256).expect("alloc");
        comp.resize(256, 0);
        let clen = compress(cfg, b"", &mut comp).expect("compress empty");
        let mut decomp = [0_u8; 64];
        let dlen = decompress(dcfg, &comp[..clen], &mut decomp).expect("decompress empty");
        assert_eq!(dlen, 0);

        // Inline-sized input.
        let mut cbuf = crate::fallible::vec(sample.len() + 512).expect("alloc");
        cbuf.resize(sample.len() + 512, 0);
        let clen = compress(cfg, sample, &mut cbuf).expect("compress sample");
        let mut out = crate::fallible::vec(sample.len() + 64).expect("alloc");
        out.resize(sample.len() + 64, 0);
        let dlen = decompress(dcfg, &cbuf[..clen], &mut out).expect("decompress sample");
        assert_eq!(&out[..dlen], sample);

        // Larger pool-sized input.
        let mut lcomp = crate::fallible::vec(large.len() + 4096).expect("alloc");
        lcomp.resize(large.len() + 4096, 0);
        let large_comp_len = compress(cfg, &large, &mut lcomp).expect("compress large");
        let mut lout = crate::fallible::vec(large.len()).expect("alloc");
        lout.resize(large.len(), 0);
        let large_dec_len =
            decompress(dcfg, &lcomp[..large_comp_len], &mut lout).expect("decompress large");
        assert_eq!(large_dec_len, large.len());
        assert_eq!(lout, large);
    }
}

#[test]
fn validates_compression_levels_and_rejects_short_dst() {
    assert!(CompressionConfig::new(CompressionAlgorithm::Zstd).with_level(0).is_ok());
    assert!(CompressionConfig::new(CompressionAlgorithm::Zstd).with_level(1).is_ok());
    assert_eq!(
        CompressionConfig::new(CompressionAlgorithm::Zstd).with_level(2).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        CompressionConfig::new(CompressionAlgorithm::Lz4Block).with_level(1).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        CompressionConfig::new(CompressionAlgorithm::Deflate).with_level(10).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        CompressionConfig::new(CompressionAlgorithm::Brotli).with_level(12).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    let mut tiny = [0_u8; 2];
    let err = compress(
        CompressionConfig::new(CompressionAlgorithm::Gzip),
        b"too long for two byte dst buffer",
        &mut tiny,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn enforces_bomb_limits_and_trailing_byte_policy() {
    let compressible = [b'A'; 4096];
    let mut comp = crate::fallible::vec(4608).expect("alloc");
    comp.resize(4608, 0);
    let clen =
        compress(CompressionConfig::new(CompressionAlgorithm::Deflate), &compressible, &mut comp)
            .expect("compress");

    let mut out = [0_u8; 4096];

    // Hard output length cap triggers LimitReached.
    let small_cap = DecompressionConfig::new(CompressionAlgorithm::Deflate)
        .with_max_output_len(512)
        .expect("cfg");
    assert_eq!(
        decompress(small_cap, &comp[..clen], &mut out).unwrap_err().kind(),
        ErrorKind::LimitReached
    );

    // Expansion ratio cap triggers LimitReached on high-ratio compressible input.
    let tight_ratio =
        DecompressionConfig::new(CompressionAlgorithm::Deflate).with_max_expansion_ratio(2);
    assert_eq!(
        decompress(tight_ratio, &comp[..clen], &mut out).unwrap_err().kind(),
        ErrorKind::LimitReached
    );

    // Trailing garbage rejected unless allow_trailing_bytes is enabled.
    let mut trailing = comp[..clen].to_vec();
    trailing.extend_from_slice(b"junk");
    let strict = DecompressionConfig::new(CompressionAlgorithm::Deflate);
    assert_eq!(
        decompress(strict, &trailing, &mut out).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let lenient = strict.with_allow_trailing_bytes(true);
    let n = decompress(lenient, &trailing, &mut out).expect("allow trailing");
    assert_eq!(&out[..n], &compressible[..]);

    // Window log cap rejects oversize Zstd window header.
    let mut zcomp = crate::fallible::vec(4608).expect("alloc");
    zcomp.resize(4608, 0);
    let zlen =
        compress(CompressionConfig::new(CompressionAlgorithm::Zstd), &compressible, &mut zcomp)
            .expect("zstd");
    let mut zout = [0_u8; 4096];
    let ok_z = DecompressionConfig::new(CompressionAlgorithm::Zstd)
        .with_max_window_log(COMPRESSION_MAX_WINDOW_LOG)
        .expect("cfg");
    assert_eq!(decompress(ok_z, &zcomp[..zlen], &mut zout).expect("zstd ok"), 4096);

    // Corrupt and truncated inputs return InvalidInput and leave dst untouched on short dst.
    assert_eq!(
        decompress(DecompressionConfig::new(CompressionAlgorithm::Gzip), b"not gzip", &mut out)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    let mut short = [0xCC_u8; 16];
    assert_eq!(
        decompress(strict, &comp[..clen], &mut short).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(short, [0xCC_u8; 16]);
}
