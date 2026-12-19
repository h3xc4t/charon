//! Non-cryptographic buffer checksums (`checksum` feature, off by default).
//!
//! Strictly separated from cryptographic primitives in
//! [`crate::crypto`]: these algorithms detect accidental corruption only and
//! provide no collision or preimage resistance.

use core::hash::Hasher as _;

use adler2::Adler32;
use twox_hash::{XxHash3_64, XxHash64};

/// Supported non-cryptographic checksum algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChecksumAlgorithm {
    /// CRC-32 (IEEE 802.3 / ISO 3309 polynomial, 32-bit).
    Crc32,
    /// CRC-32C (Castagnoli polynomial, 32-bit).
    Crc32c,
    /// Adler-32 (RFC 1950 / zlib, 32-bit).
    Adler32,
    /// xxHash64 (64-bit) with caller-provided `seed`.
    XxHash64 {
        /// Initial seed value.
        seed: u64,
    },
    /// XXH3-64 (64-bit) with caller-provided `seed`.
    Xxh3_64 {
        /// Initial seed value.
        seed: u64,
    },
}

impl ChecksumAlgorithm {
    /// Width of the produced checksum in bits (`32` or `64`).
    #[must_use]
    pub const fn bit_width(self) -> u8 {
        match self {
            Self::Crc32 | Self::Crc32c | Self::Adler32 => 32,
            Self::XxHash64 { .. } | Self::Xxh3_64 { .. } => 64,
        }
    }
}

/// Computed non-cryptographic checksum returned by [`checksum`] and
/// [`Done::Checksum`](crate::op::Done::Checksum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Checksum {
    algorithm: ChecksumAlgorithm,
    value: u64,
}

impl Checksum {
    /// Creates a [`Checksum`] value (crate-internal constructor for tests and
    /// completion construction).
    #[must_use]
    pub(crate) const fn new(algorithm: ChecksumAlgorithm, value: u64) -> Self {
        Self { algorithm, value }
    }

    /// Algorithm that produced this checksum.
    #[must_use]
    pub const fn algorithm(&self) -> ChecksumAlgorithm {
        self.algorithm
    }

    /// Checksum value widened to `u64` (upper 32 bits are zero for 32-bit
    /// algorithms).
    #[must_use]
    pub const fn as_u64(&self) -> u64 {
        self.value
    }

    /// 32-bit checksum value when `self.algorithm()` produces a 32-bit width,
    /// or `None` for 64-bit algorithms.
    #[must_use]
    pub fn as_u32(&self) -> Option<u32> {
        if self.algorithm.bit_width() == 32 { u32::try_from(self.value).ok() } else { None }
    }
}

/// Computes a non-cryptographic checksum over `data`.
#[must_use]
pub fn checksum(algorithm: ChecksumAlgorithm, data: &[u8]) -> Checksum {
    let value = match algorithm {
        ChecksumAlgorithm::Crc32 => u64::from(crc32fast::hash(data)),
        ChecksumAlgorithm::Crc32c => u64::from(crc32c::crc32c(data)),
        ChecksumAlgorithm::Adler32 => {
            let mut hasher = Adler32::new();
            hasher.write_slice(data);
            u64::from(hasher.checksum())
        }
        ChecksumAlgorithm::XxHash64 { seed } => {
            let mut hasher = XxHash64::with_seed(seed);
            hasher.write(data);
            hasher.finish()
        }
        ChecksumAlgorithm::Xxh3_64 { seed } => XxHash3_64::oneshot_with_seed(seed, data),
    };
    Checksum::new(algorithm, value)
}

#[cfg(test)]
#[path = "../tests/unit/portable/checksum.rs"]
mod tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/checksum.rs"]
mod proofs;
