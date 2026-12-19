use super::*;

fn any_algorithm() -> CompressionAlgorithm {
    match kani::any::<u8>() {
        0 => CompressionAlgorithm::Zstd,
        1 => CompressionAlgorithm::Lz4Block,
        2 => CompressionAlgorithm::Lz4Frame,
        3 => CompressionAlgorithm::Deflate,
        4 => CompressionAlgorithm::Gzip,
        5 => CompressionAlgorithm::Zlib,
        _ => CompressionAlgorithm::Brotli,
    }
}

#[kani::proof]
fn compression_config_level_bounds_are_exact() {
    let alg = any_algorithm();
    let level: u8 = kani::any();
    let (min, max) = alg.level_range();
    assert!(min <= max);
    assert!(alg.default_level() >= min && alg.default_level() <= max);
    match CompressionConfig::new(alg).with_level(level) {
        Ok(cfg) => {
            assert_eq!(cfg.algorithm(), alg);
            assert_eq!(cfg.level(), level);
            assert!(level >= min && level <= max);
            assert!(cfg.validate().is_ok());
        }
        Err(err) => {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(level < min || level > max);
        }
    }
}

#[kani::proof]
fn decompression_config_caps_never_overflow_and_validate_bounds() {
    let alg = any_algorithm();
    let max_out: usize = kani::any();
    let wlog: u8 = kani::any();
    let ratio: u32 = kani::any();
    let input_len: usize = kani::any();

    let cfg = DecompressionConfig::new(alg).with_max_expansion_ratio(ratio);
    match (cfg.with_max_output_len(max_out), cfg.with_max_window_log(wlog)) {
        (Ok(c1), Ok(c2)) => {
            assert!(c1.max_output_len() >= 1);
            assert!(c1.max_output_len() <= COMPRESSION_HARD_MAX_OUTPUT_LEN);
            assert!(c2.max_window_log() >= COMPRESSION_MIN_WINDOW_LOG);
            assert!(c2.max_window_log() <= COMPRESSION_MAX_WINDOW_LOG);
            let combined = c1.with_max_window_log(wlog).expect("already validated");
            assert!(combined.validate().is_ok());
            if ratio == 0 {
                assert!(combined.ratio_cap(input_len).is_none());
            } else {
                let cap = combined.ratio_cap(input_len).expect("ratio nonzero");
                assert!(cap >= EXPANSION_RATIO_MIN_INPUT);
            }
        }
        _ => {}
    }
}

/// Negative control verifying Kani reports impossible output-cap failures.
#[kani::proof]
#[kani::should_panic]
fn compression_negative_control_panics_on_zero_cap() {
    let max_out: usize = kani::any();
    kani::assume(max_out == 0);
    assert!(
        DecompressionConfig::new(CompressionAlgorithm::Zstd).with_max_output_len(max_out).is_ok(),
        "intentional negative control"
    );
}
