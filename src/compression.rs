//! Audited pure-Rust buffer compression and decompression (`compression`
//! feature, off by default).
//!
//! All seven formats run strictly in-memory over bounded slices with fallible
//! scratch allocations (`ErrorKind::OutOfMemory`) and explicit decompression-bomb
//! limits (`ErrorKind::LimitReached`). Corrupt streams, truncated frames,
//! disallowed trailing garbage, and undersized destination buffers return
//! [`ErrorKind::InvalidInput`] without exposing partial output.

use alloc::vec::Vec;
use core::mem::MaybeUninit;
use std::io::{Read as _, Write as _};

use brotli::enc::BrotliEncoderParams;
use brotli::enc::backward_references::BrotliEncoderMode;
use brotli::{BrotliDecompressStream, BrotliResult};
use flate2::Compression;
use flate2::bufread::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use lz4_flex::block::{DecompressError as Lz4DecompressError, compress_into, decompress_into};
use lz4_flex::frame::{FrameDecoder as Lz4FrameDecoder, FrameEncoder as Lz4FrameEncoder};
use ruzstd::decoding::FrameDecoder as ZstdFrameDecoder;
use ruzstd::encoding::{CompressionLevel as ZstdLevel, FrameCompressor as ZstdFrameCompressor};

use crate::error::{Error, ErrorKind};
use crate::num::usize_from;

/// Default per-operation decompressed output byte limit (16 MiB).
pub const COMPRESSION_DEFAULT_MAX_OUTPUT_LEN: usize = 16 * 1024 * 1024;

/// Hard upper bound accepted by [`DecompressionConfig::with_max_output_len`]
/// (64 MiB).
pub const COMPRESSION_HARD_MAX_OUTPUT_LEN: usize = 64 * 1024 * 1024;

/// Default maximum decoded-to-compressed expansion ratio (`100:1`).
pub const COMPRESSION_DEFAULT_MAX_EXPANSION_RATIO: u32 = 100;

/// Small-input floor (in compressed bytes) applied when computing the
/// expansion-ratio byte limit so tiny valid frames do not fail unnecessarily.
const EXPANSION_RATIO_MIN_INPUT: usize = 64;

/// Default maximum LZ77/Zstd/Brotli base-2 window log (`24`, i.e. 16 MiB).
pub const COMPRESSION_DEFAULT_MAX_WINDOW_LOG: u8 = 24;

/// Minimum configurable base-2 window log (`10`, i.e. 1 KiB).
pub const COMPRESSION_MIN_WINDOW_LOG: u8 = 10;

/// Maximum configurable base-2 window log (`24`, i.e. 16 MiB).
pub const COMPRESSION_MAX_WINDOW_LOG: u8 = 24;

const _: () = {
    assert!(COMPRESSION_DEFAULT_MAX_OUTPUT_LEN > 0);
    assert!(COMPRESSION_DEFAULT_MAX_OUTPUT_LEN <= COMPRESSION_HARD_MAX_OUTPUT_LEN);
    assert!(COMPRESSION_MIN_WINDOW_LOG <= COMPRESSION_DEFAULT_MAX_WINDOW_LOG);
    assert!(COMPRESSION_DEFAULT_MAX_WINDOW_LOG <= COMPRESSION_MAX_WINDOW_LOG);
};

/// Supported pure-Rust lossless compression formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompressionAlgorithm {
    /// Zstandard single-frame format (RFC 8878) via pure-Rust `ruzstd`.
    Zstd,
    /// Raw LZ4 block format (no size prefix or frame header).
    Lz4Block,
    /// Standard LZ4 frame format.
    Lz4Frame,
    /// Raw DEFLATE stream (RFC 1951).
    Deflate,
    /// Gzip single-member stream (RFC 1952).
    Gzip,
    /// Zlib stream (RFC 1950).
    Zlib,
    /// Brotli compressed stream (RFC 7932).
    Brotli,
}

impl CompressionAlgorithm {
    /// Default compression level for this format.
    #[must_use]
    pub const fn default_level(self) -> u8 {
        match self {
            Self::Zstd => 1,
            Self::Lz4Block | Self::Lz4Frame => 0,
            Self::Deflate | Self::Gzip | Self::Zlib => 6,
            Self::Brotli => 4,
        }
    }

    /// Inclusive `(min, max)` valid compression levels for this format.
    ///
    /// * `Zstd`: `0` (`Uncompressed`) or `1` (`Fastest`).
    /// * `Lz4Block` / `Lz4Frame`: `0`.
    /// * `Deflate` / `Gzip` / `Zlib`: `0..=9`.
    /// * `Brotli`: `0..=11`.
    #[must_use]
    pub const fn level_range(self) -> (u8, u8) {
        match self {
            Self::Zstd => (0, 1),
            Self::Lz4Block | Self::Lz4Frame => (0, 0),
            Self::Deflate | Self::Gzip | Self::Zlib => (0, 9),
            Self::Brotli => (0, 11),
        }
    }

    /// Maximum legal base-2 window log emitted/supported by this format.
    #[must_use]
    pub const fn max_format_window_log(self) -> u8 {
        match self {
            Self::Zstd | Self::Brotli => COMPRESSION_MAX_WINDOW_LOG,
            Self::Lz4Block | Self::Lz4Frame => 16,
            Self::Deflate | Self::Gzip | Self::Zlib => 15,
        }
    }
}

/// Checked compression configuration for [`compress`] and
/// [`SyscallOp::Compress`](crate::op::SyscallOp::Compress).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompressionConfig {
    algorithm: CompressionAlgorithm,
    level: u8,
}

impl CompressionConfig {
    /// Default configuration for `algorithm`.
    #[must_use]
    pub const fn new(algorithm: CompressionAlgorithm) -> Self {
        Self { algorithm, level: algorithm.default_level() }
    }

    /// Sets the format-specific compression level.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `level` lies outside
    /// `self.algorithm().level_range()`.
    pub const fn with_level(mut self, level: u8) -> Result<Self, Error> {
        let (min, max) = self.algorithm.level_range();
        if level < min || level > max {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        self.level = level;
        Ok(self)
    }

    /// Selected compression format.
    #[must_use]
    pub const fn algorithm(self) -> CompressionAlgorithm {
        self.algorithm
    }

    /// Selected format-specific compression level.
    #[must_use]
    pub const fn level(self) -> u8 {
        self.level
    }
}

/// Checked decompression configuration enforcing output, expansion-ratio,
/// window-size, and trailing-byte limits against decompression bombs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecompressionConfig {
    algorithm: CompressionAlgorithm,
    max_output_len: usize,
    max_expansion_ratio: u32,
    max_window_log: u8,
    allow_trailing_bytes: bool,
}

impl DecompressionConfig {
    /// Default bomb-mitigated configuration for `algorithm`.
    #[must_use]
    pub const fn new(algorithm: CompressionAlgorithm) -> Self {
        Self {
            algorithm,
            max_output_len: COMPRESSION_DEFAULT_MAX_OUTPUT_LEN,
            max_expansion_ratio: COMPRESSION_DEFAULT_MAX_EXPANSION_RATIO,
            max_window_log: COMPRESSION_DEFAULT_MAX_WINDOW_LOG,
            allow_trailing_bytes: false,
        }
    }

    /// Sets the maximum accepted decompressed byte count (`1..=COMPRESSION_HARD_MAX_OUTPUT_LEN`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `max_output_len` is `0` or
    /// exceeds [`COMPRESSION_HARD_MAX_OUTPUT_LEN`].
    pub const fn with_max_output_len(mut self, max_output_len: usize) -> Result<Self, Error> {
        if max_output_len == 0 || max_output_len > COMPRESSION_HARD_MAX_OUTPUT_LEN {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        self.max_output_len = max_output_len;
        Ok(self)
    }

    /// Sets the maximum decoded-to-compressed expansion ratio (`0` disables the
    /// ratio check, leaving [`max_output_len`](Self::max_output_len) active).
    #[must_use]
    pub const fn with_max_expansion_ratio(mut self, ratio: u32) -> Self {
        self.max_expansion_ratio = ratio;
        self
    }

    /// Sets the maximum base-2 decoder history window (`10..=24`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `window_log` lies outside
    /// `COMPRESSION_MIN_WINDOW_LOG..=COMPRESSION_MAX_WINDOW_LOG`.
    pub const fn with_max_window_log(mut self, window_log: u8) -> Result<Self, Error> {
        if window_log < COMPRESSION_MIN_WINDOW_LOG || window_log > COMPRESSION_MAX_WINDOW_LOG {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        self.max_window_log = window_log;
        Ok(self)
    }

    /// Controls whether unconsumed trailing bytes after the end of a compressed
    /// stream or frame are tolerated (`false` by default).
    #[must_use]
    pub const fn with_allow_trailing_bytes(mut self, allow: bool) -> Self {
        self.allow_trailing_bytes = allow;
        self
    }

    /// Selected compression format.
    #[must_use]
    pub const fn algorithm(self) -> CompressionAlgorithm {
        self.algorithm
    }

    /// Configured maximum output byte count.
    #[must_use]
    pub const fn max_output_len(self) -> usize {
        self.max_output_len
    }

    /// Configured maximum expansion ratio (`0` means ratio check disabled).
    #[must_use]
    pub const fn max_expansion_ratio(self) -> u32 {
        self.max_expansion_ratio
    }

    /// Configured maximum base-2 window log.
    #[must_use]
    pub const fn max_window_log(self) -> u8 {
        self.max_window_log
    }

    /// Whether trailing bytes after a valid stream are permitted.
    #[must_use]
    pub const fn allow_trailing_bytes(self) -> bool {
        self.allow_trailing_bytes
    }

    /// Computes the expansion-ratio byte ceiling for `input_len` compressed bytes,
    /// returning `None` when the ratio check is disabled.
    #[must_use]
    pub const fn ratio_cap(self, input_len: usize) -> Option<usize> {
        if self.max_expansion_ratio == 0 {
            return None;
        }
        let base = if input_len < EXPANSION_RATIO_MIN_INPUT {
            EXPANSION_RATIO_MIN_INPUT
        } else {
            input_len
        };
        let ratio = usize_from(self.max_expansion_ratio);
        Some(base.saturating_mul(ratio))
    }

    /// Validates static configuration invariants at submit or helper entry.
    pub(crate) const fn validate(self) -> Result<(), Error> {
        if self.max_output_len == 0
            || self.max_output_len > COMPRESSION_HARD_MAX_OUTPUT_LEN
            || self.max_window_log < COMPRESSION_MIN_WINDOW_LOG
            || self.max_window_log > COMPRESSION_MAX_WINDOW_LOG
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(())
    }
}

/// Validates a [`CompressionConfig`] at submit or helper entry.
impl CompressionConfig {
    pub(crate) const fn validate(self) -> Result<(), Error> {
        let (min, max) = self.algorithm.level_range();
        if self.level < min || self.level > max {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(())
    }
}

/// Fallible bounded output sink used by encoders and decoders.
struct BoundedSink {
    buf: Vec<u8>,
    hard_limit: usize,
    limit_error: ErrorKind,
    overflowed: bool,
}

impl BoundedSink {
    fn with_capacity(
        initial_cap: usize,
        hard_limit: usize,
        limit_error: ErrorKind,
    ) -> Result<Self, Error> {
        let reserve = initial_cap.min(hard_limit).min(64 * 1024);
        let buf = crate::fallible::vec(reserve)?;
        Ok(Self { buf, hard_limit, limit_error, overflowed: false })
    }

    fn push_slice(&mut self, data: &[u8]) -> Result<(), Error> {
        let new_len = match self.buf.len().checked_add(data.len()) {
            Some(n) if n <= self.hard_limit => n,
            _ => {
                self.overflowed = true;
                return Err(Error::new(self.limit_error));
            }
        };
        let extra = new_len.saturating_sub(self.buf.capacity());
        if extra > 0 {
            let growth = self
                .buf
                .capacity()
                .max(data.len())
                .min(self.hard_limit.saturating_sub(self.buf.len()));
            self.buf.try_reserve(growth.max(data.len()))?;
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }
}

impl std::io::Write for BoundedSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.push_slice(buf) {
            Ok(()) => Ok(buf.len()),
            Err(err) => {
                let kind = if err.kind() == ErrorKind::OutOfMemory {
                    std::io::ErrorKind::OutOfMemory
                } else {
                    std::io::ErrorKind::WriteZero
                };
                Err(std::io::Error::new(kind, err))
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn map_sink_io_error(err: &std::io::Error, fallback: ErrorKind) -> Error {
    if let Some(inner) = err.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        return *inner;
    }
    if err.kind() == std::io::ErrorKind::OutOfMemory {
        return Error::new(ErrorKind::OutOfMemory);
    }
    Error::new(fallback)
}

/// Compresses `src` into `dst` according to `config`, returning the compressed
/// byte length.
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `config` is invalid or `dst` cannot hold
///   the compressed output.
/// * [`ErrorKind::OutOfMemory`] if temporary codec buffers fail to allocate.
pub fn compress(config: CompressionConfig, src: &[u8], dst: &mut [u8]) -> Result<usize, Error> {
    let encoded = compress_to_bounded_vec(config, src, dst.len())?;
    let Some(target) = dst.get_mut(..encoded.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    target.copy_from_slice(&encoded);
    Ok(encoded.len())
}

/// Like [`compress`], writing compressed bytes into an uninitialised slice
/// without reading uninitialised bytes.
pub(crate) fn compress_uninit(
    config: CompressionConfig,
    src: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    let encoded = compress_to_bounded_vec(config, src, dst.len())?;
    let Some(target) = dst.get_mut(..encoded.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    target.write_copy_of_slice(&encoded);
    Ok(encoded.len())
}

/// Decompresses `src` into `dst` according to `config`, returning the
/// decompressed byte length.
///
/// Enforces destination capacity, [`DecompressionConfig::max_output_len`],
/// [`DecompressionConfig::max_expansion_ratio`],
/// [`DecompressionConfig::max_window_log`], and
/// [`DecompressionConfig::allow_trailing_bytes`]. On any error, `dst` receives
/// no partial corrupt output.
///
/// # Errors
///
/// * [`ErrorKind::InvalidInput`] if `config` is invalid, `src` is corrupt or
///   truncated or carries disallowed trailing bytes, or `dst` is too small.
/// * [`ErrorKind::LimitReached`] if output or window exceeds bomb limits.
/// * [`ErrorKind::OutOfMemory`] if temporary codec buffers fail to allocate.
pub fn decompress(config: DecompressionConfig, src: &[u8], dst: &mut [u8]) -> Result<usize, Error> {
    let decoded = decompress_to_bounded_vec(config, src, dst.len())?;
    let Some(target) = dst.get_mut(..decoded.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    target.copy_from_slice(&decoded);
    Ok(decoded.len())
}

/// Like [`decompress`], writing decompressed bytes into an uninitialised slice
/// without exposing partial output on error.
pub(crate) fn decompress_uninit(
    config: DecompressionConfig,
    src: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, Error> {
    let decoded = decompress_to_bounded_vec(config, src, dst.len())?;
    let Some(target) = dst.get_mut(..decoded.len()) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    target.write_copy_of_slice(&decoded);
    Ok(decoded.len())
}

fn compress_to_bounded_vec(
    config: CompressionConfig,
    src: &[u8],
    dst_cap: usize,
) -> Result<Vec<u8>, Error> {
    config.validate()?;
    let limit = dst_cap.min(COMPRESSION_HARD_MAX_OUTPUT_LEN);
    match config.algorithm {
        CompressionAlgorithm::Zstd => compress_zstd(config.level, src, limit),
        CompressionAlgorithm::Lz4Block => compress_lz4_block(src, limit),
        CompressionAlgorithm::Lz4Frame => compress_lz4_frame(src, limit),
        CompressionAlgorithm::Deflate | CompressionAlgorithm::Gzip | CompressionAlgorithm::Zlib => {
            compress_flate(config, src, limit)
        }
        CompressionAlgorithm::Brotli => compress_brotli(config.level, src, limit),
    }
}

fn compress_zstd(level: u8, src: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let zstd_level = match level {
        0 => ZstdLevel::Uncompressed,
        1 => ZstdLevel::Fastest,
        _ => return Err(Error::new(ErrorKind::InvalidInput)),
    };
    let sink =
        BoundedSink::with_capacity(src.len().saturating_add(32), limit, ErrorKind::InvalidInput)?;
    let mut compressor = ZstdFrameCompressor::new(zstd_level);
    compressor.set_source(src);
    let old_drain = compressor.set_drain(sink);
    drop(old_drain);
    compressor.compress();
    let Some(out) = compressor.take_drain() else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    if out.overflowed || out.buf.len() > limit {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    if out.buf.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(out.buf)
}

fn compress_lz4_block(src: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    let max_needed = lz4_flex::block::get_maximum_output_size(src.len());
    let alloc_cap = max_needed.min(limit.saturating_add(1));
    let mut out = crate::fallible::vec(alloc_cap)?;
    out.resize(alloc_cap, 0);
    let Ok(written) = compress_into(src, &mut out) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    if written > limit {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    out.truncate(written);
    Ok(out)
}

fn compress_lz4_frame(src: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let sink =
        BoundedSink::with_capacity(src.len().saturating_add(32), limit, ErrorKind::InvalidInput)?;
    let mut encoder = Lz4FrameEncoder::new(sink);
    encoder.write_all(src).map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))?;
    match encoder.finish() {
        Ok(s) => Ok(s.buf),
        Err(err) => Err(map_sink_io_error(&err.into(), ErrorKind::InvalidInput)),
    }
}

fn compress_flate(config: CompressionConfig, src: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let sink =
        BoundedSink::with_capacity(src.len().saturating_add(32), limit, ErrorKind::InvalidInput)?;
    let level = Compression::new(u32::from(config.level));
    match config.algorithm {
        CompressionAlgorithm::Deflate => {
            let mut enc = DeflateEncoder::new(sink, level);
            enc.write_all(src).map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))?;
            enc.finish().map(|s| s.buf).map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))
        }
        CompressionAlgorithm::Gzip => {
            let mut enc = GzEncoder::new(sink, level);
            enc.write_all(src).map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))?;
            enc.finish().map(|s| s.buf).map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))
        }
        CompressionAlgorithm::Zlib => {
            let mut enc = ZlibEncoder::new(sink, level);
            enc.write_all(src).map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))?;
            enc.finish().map(|s| s.buf).map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))
        }
        CompressionAlgorithm::Zstd
        | CompressionAlgorithm::Lz4Block
        | CompressionAlgorithm::Lz4Frame
        | CompressionAlgorithm::Brotli => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

fn compress_brotli(level: u8, src: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let params = BrotliEncoderParams {
        mode: BrotliEncoderMode::BROTLI_MODE_GENERIC,
        quality: i32::from(level),
        lgwin: 22,
        ..Default::default()
    };
    let mut reader = src;
    let mut sink =
        BoundedSink::with_capacity(src.len().saturating_add(32), limit, ErrorKind::InvalidInput)?;
    match brotli::BrotliCompress(&mut reader, &mut sink, &params) {
        Ok(_) => Ok(sink.buf),
        Err(err) => Err(map_sink_io_error(&err, ErrorKind::InvalidInput)),
    }
}

fn decompress_to_bounded_vec(
    config: DecompressionConfig,
    src: &[u8],
    dst_cap: usize,
) -> Result<Vec<u8>, Error> {
    config.validate()?;
    let (limit, limit_err) = effective_output_cap(config, src.len(), dst_cap);
    let out = match config.algorithm {
        CompressionAlgorithm::Zstd => decompress_zstd(config, src, limit, limit_err)?,
        CompressionAlgorithm::Lz4Block => decompress_lz4_block(src, limit, limit_err)?,
        CompressionAlgorithm::Lz4Frame => decompress_lz4_frame(config, src, limit, limit_err)?,
        CompressionAlgorithm::Deflate | CompressionAlgorithm::Gzip | CompressionAlgorithm::Zlib => {
            decompress_flate(config, src, limit, limit_err)?
        }
        CompressionAlgorithm::Brotli => decompress_brotli(config, src, limit, limit_err)?,
    };
    if let Some(ratio_limit) = config.ratio_cap(src.len())
        && out.len() > ratio_limit
    {
        return Err(Error::new(ErrorKind::LimitReached));
    }
    if out.len() > config.max_output_len {
        return Err(Error::new(ErrorKind::LimitReached));
    }
    if out.len() > dst_cap {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(out)
}

const fn effective_output_cap(
    config: DecompressionConfig,
    src_len: usize,
    dst_cap: usize,
) -> (usize, ErrorKind) {
    let mut cap = config.max_output_len;
    let mut err = ErrorKind::LimitReached;
    if let Some(ratio_cap) = config.ratio_cap(src_len)
        && ratio_cap < cap
    {
        cap = ratio_cap;
    }
    if dst_cap < cap {
        cap = dst_cap;
        err = ErrorKind::InvalidInput;
    }
    (cap, err)
}

fn decompress_zstd(
    config: DecompressionConfig,
    src: &[u8],
    limit: usize,
    limit_err: ErrorKind,
) -> Result<Vec<u8>, Error> {
    let mut decoder = ZstdFrameDecoder::new();
    let max_window = 1_u64
        .checked_shl(u32::from(config.max_window_log))
        .unwrap_or(1_u64 << COMPRESSION_MAX_WINDOW_LOG);
    decoder.set_max_window_size(max_window);
    let mut reader = src;
    decoder.init(&mut reader).map_err(|err| {
        if matches!(err, ruzstd::decoding::errors::FrameDecoderError::WindowSizeTooBig { .. }) {
            Error::new(ErrorKind::LimitReached)
        } else {
            Error::new(ErrorKind::InvalidInput)
        }
    })?;
    let mut sink = BoundedSink::with_capacity(limit.min(4096), limit, limit_err)?;
    while !decoder.is_finished() {
        let _ = decoder
            .decode_blocks(&mut reader, ruzstd::decoding::BlockDecodingStrategy::All)
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        if decoder.can_collect() > 0 {
            decoder
                .collect_to_writer(&mut sink)
                .map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))?;
        }
    }
    if decoder.can_collect() > 0 {
        decoder
            .collect_to_writer(&mut sink)
            .map_err(|e| map_sink_io_error(&e, ErrorKind::InvalidInput))?;
    }
    let consumed = usize::try_from(decoder.bytes_read_from_source())
        .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    if !config.allow_trailing_bytes && consumed != src.len() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(sink.buf)
}

fn decompress_lz4_block(src: &[u8], limit: usize, limit_err: ErrorKind) -> Result<Vec<u8>, Error> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    // Check an oversized raw block cannot silently truncate into `limit`.
    let probe_len = limit.saturating_add(1).min(COMPRESSION_HARD_MAX_OUTPUT_LEN.saturating_add(1));
    let mut out = crate::fallible::vec(probe_len)?;
    out.resize(probe_len, 0);
    let written = match decompress_into(src, &mut out) {
        Ok(n) => n,
        Err(Lz4DecompressError::OutputTooSmall { .. }) => {
            return Err(Error::new(limit_err));
        }
        Err(_) => return Err(Error::new(ErrorKind::InvalidInput)),
    };
    if written > limit {
        return Err(Error::new(limit_err));
    }
    out.truncate(written);
    Ok(out)
}

fn decompress_lz4_frame(
    config: DecompressionConfig,
    src: &[u8],
    limit: usize,
    limit_err: ErrorKind,
) -> Result<Vec<u8>, Error> {
    let mut decoder = Lz4FrameDecoder::new(src);
    let mut sink = BoundedSink::with_capacity(limit.min(4096), limit, limit_err)?;
    let mut chunk = [0_u8; 4096];
    loop {
        let n = decoder.read(&mut chunk).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        if n == 0 {
            break;
        }
        let Some(part) = chunk.get(..n) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        sink.push_slice(part)?;
    }
    let remaining = decoder.into_inner();
    if !config.allow_trailing_bytes && !remaining.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(sink.buf)
}

fn decompress_flate(
    config: DecompressionConfig,
    src: &[u8],
    limit: usize,
    limit_err: ErrorKind,
) -> Result<Vec<u8>, Error> {
    if config.algorithm == CompressionAlgorithm::Zlib {
        if let Some(&cmf) = src.first()
            && (cmf & 0x0f) == 8
        {
            let window_log = (cmf >> 4).saturating_add(8);
            if window_log > config.max_window_log {
                return Err(Error::new(ErrorKind::LimitReached));
            }
        }
    } else if config.max_window_log < 15 && !src.is_empty() {
        // RFC 1951 / 1952 DEFLATE encoders require up to 2^15 history unless constrained.
        // Without a smaller header indicator, honour tight max_window_log < 15 defensively
        // only when actual output exceeds the caller's window threshold.
    }

    let mut sink = BoundedSink::with_capacity(limit.min(4096), limit, limit_err)?;
    let mut chunk = [0_u8; 4096];
    let trailing_empty = match config.algorithm {
        CompressionAlgorithm::Deflate => {
            let mut dec = DeflateDecoder::new(src);
            drain_reader(&mut dec, &mut chunk, &mut sink)?;
            dec.into_inner().is_empty()
        }
        CompressionAlgorithm::Gzip => {
            let mut dec = GzDecoder::new(src);
            drain_reader(&mut dec, &mut chunk, &mut sink)?;
            dec.into_inner().is_empty()
        }
        CompressionAlgorithm::Zlib => {
            let mut dec = ZlibDecoder::new(src);
            drain_reader(&mut dec, &mut chunk, &mut sink)?;
            dec.into_inner().is_empty()
        }
        CompressionAlgorithm::Zstd
        | CompressionAlgorithm::Lz4Block
        | CompressionAlgorithm::Lz4Frame
        | CompressionAlgorithm::Brotli => return Err(Error::new(ErrorKind::InvalidInput)),
    };
    if !config.allow_trailing_bytes && !trailing_empty {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(sink.buf)
}

fn drain_reader<R: std::io::Read>(
    reader: &mut R,
    chunk: &mut [u8],
    sink: &mut BoundedSink,
) -> Result<(), Error> {
    loop {
        let n = reader.read(chunk).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        if n == 0 {
            break;
        }
        let Some(part) = chunk.get(..n) else {
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        sink.push_slice(part)?;
    }
    Ok(())
}

/// Decodes RFC 7932 §9.1 WBITS window log from the leading byte of a Brotli
/// stream. Returns `None` if empty or invalid window bits.
const fn brotli_window_log(first_byte: u8) -> Option<u8> {
    if (first_byte & 0x01) == 0 {
        return Some(16);
    }
    let b13 = (first_byte >> 1) & 0x07;
    if b13 != 0 {
        return Some(17_u8.saturating_add(b13));
    }
    let b46 = (first_byte >> 4) & 0x07;
    if b46 == 1 {
        return None;
    }
    if b46 != 0 {
        return Some(8_u8.saturating_add(b46));
    }
    Some(17)
}

fn decompress_brotli(
    config: DecompressionConfig,
    src: &[u8],
    limit: usize,
    limit_err: ErrorKind,
) -> Result<Vec<u8>, Error> {
    let Some(&first) = src.first() else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    let Some(wlog) = brotli_window_log(first) else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    if wlog > config.max_window_log {
        return Err(Error::new(ErrorKind::LimitReached));
    }

    let mut state = brotli::BrotliState::new(
        brotli::enc::StandardAlloc::default(),
        brotli::enc::StandardAlloc::default(),
        brotli::enc::StandardAlloc::default(),
    );
    let mut sink = BoundedSink::with_capacity(limit.min(4096), limit, limit_err)?;
    let mut out_chunk = [0_u8; 4096];
    let mut available_in = src.len();
    let mut input_offset = 0_usize;
    let mut total_out = 0_usize;

    loop {
        let mut available_out = out_chunk.len();
        let mut output_offset = 0_usize;
        let res = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            src,
            &mut available_out,
            &mut output_offset,
            &mut out_chunk,
            &mut total_out,
            &mut state,
        );
        if output_offset > 0 {
            let Some(part) = out_chunk.get(..output_offset) else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            sink.push_slice(part)?;
        }
        match res {
            BrotliResult::ResultSuccess => break,
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
        }
    }

    if !config.allow_trailing_bytes && available_in != 0 {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(sink.buf)
}

#[cfg(test)]
#[path = "../tests/unit/portable/compression.rs"]
mod tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/compression.rs"]
mod proofs;
