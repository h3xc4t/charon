//! Startup hardware ISA and kernel offload capabilities.
//!
//! [`HardwareCaps::probe`] detects CPU vector/crypto extensions and Linux
//! kernel offload support once when an engine starts. Callers and internal
//! dispatch tables inspect the resulting bitmask instead of repeating
//! capability checks on hot paths.
//!
//! The probe runs once per process: the first `Engine::scope` takes it and
//! the [`ProcessControlBlock`](crate::process::ProcessControlBlock) keeps
//! the result (`Probed`), so later engines open no probe socket or file.
//! `Engine::hardware_caps` reports it. Every flag is the result of an
//! attempt, never inferred (AGENTS §10).

use bitflags::bitflags;
use portable_atomic::{AtomicU32, Ordering};

bitflags! {
    /// Hardware ISA and kernel offload capabilities probed at startup.
    ///
    /// On non-Linux systems, Linux-specific offload flags (`KTLS`,
    /// `DMA_HEAP`, `RDMA`) remain unset.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct HardwareCaps: u32 {
        /// AES instruction support (`aes` on `x86`/`x86_64` and `aarch64`).
        const AES = 1 << 0;
        /// Carry-less / polynomial multiplication (`pclmulqdq` on
        /// `x86`/`x86_64`, `pmull` on `aarch64`).
        const PCLMUL = 1 << 1;
        /// `x86`/`x86_64` AVX2 vector instructions (`avx2`).
        const AVX2 = 1 << 2;
        /// `x86`/`x86_64` AVX-512 foundation, vector-length, and byte/word
        /// extensions (`avx512f` + `avx512vl` + `avx512bw`).
        const AVX512 = 1 << 3;
        /// `aarch64` NEON vector instructions (`neon`).
        const NEON = 1 << 4;
        /// Hardware SHA-2 acceleration (`sha` on `x86`/`x86_64`, `sha2` on
        /// `aarch64`).
        const SHA2 = 1 << 5;
        /// Linux kernel TLS: the kernel attaches the `tls` upper-layer
        /// protocol to a TCP socket of this process (`TCP_ULP`). Says
        /// nothing about hardware offload, which is per NIC and per
        /// socket, known only once `TLS_TX`/`TLS_RX` is set on it.
        const KTLS = 1 << 6;
        /// Linux DMA heaps: a heap under `/dev/dma_heap` opens for reading
        /// and writing. No buffer is allocated by the probe.
        const DMA_HEAP = 1 << 7;
        /// RDMA / InfiniBand class directory (`/sys/class/infiniband`)
        /// contains at least one entry.
        const RDMA = 1 << 8;
    }
}

impl HardwareCaps {
    /// Probes CPU ISA features and host kernel offload capabilities.
    ///
    /// * **CPU features** are probed via `std::arch::is_x86_feature_detected!`
    ///   on `x86`/`x86_64` and `std::arch::is_aarch64_feature_detected!` on
    ///   `aarch64`.
    /// * **`KTLS` (Linux)** is set when `setsockopt(TCP_ULP, "tls")` on a
    ///   new, unconnected TCP socket fails with `ENOTCONN`: the kernel
    ///   found the `tls` module and only refused because the socket is not
    ///   connected. `ENOENT` (module not loaded, and this process may not
    ///   load it) leaves it unset: the answer a real socket would get. A
    ///   process with `CAP_NET_ADMIN` makes the kernel load the module, as
    ///   its first kTLS socket would. Whether a given socket takes kTLS is
    ///   still decided per socket and direction.
    /// * **`DMA_HEAP` (Linux)** is set when a heap under `/dev/dma_heap`
    ///   opens for reading and writing.
    /// * **`RDMA` (Linux)** is set when `/sys/class/infiniband` contains at
    ///   least one device entry.
    ///
    /// Under Miri isolation, host filesystem probes are skipped and only CPU
    /// ISA detection runs.
    #[must_use]
    pub fn probe() -> Self {
        probe_cpu().union(probe_linux())
    }

    /// Returns `true` when hardware AES-GCM primitives (`AES` and `PCLMUL`)
    /// are available; otherwise `ChaCha20-Poly1305` should be preferred.
    #[must_use]
    pub const fn prefers_aes_gcm(self) -> bool {
        self.contains(Self::AES.union(Self::PCLMUL))
    }

    /// Returns `true` when any supported SIMD vector extension (`AVX2`,
    /// `AVX512`, or `NEON`) is available.
    #[must_use]
    pub const fn has_simd(self) -> bool {
        self.intersects(Self::AVX2.union(Self::AVX512).union(Self::NEON))
    }
}

/// The process's probe result, kept by the `ProcessControlBlock`: probed
/// on the first [`get`](Self::get), read after.
#[derive(Debug)]
pub(crate) struct Probed(AtomicU32);

impl Probed {
    /// Set once the probe ran; no capability uses it.
    const DONE: u32 = 1 << 31;

    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// The probe result, probing first if no engine has. Engines that
    /// start at once may each probe; they store the same answer.
    pub(crate) fn get(&self) -> HardwareCaps {
        // Acquire pairs with the Release store below.
        let seen = self.0.load(Ordering::Acquire);
        if seen & Self::DONE != 0 {
            return HardwareCaps::from_bits_truncate(seen);
        }
        let caps = HardwareCaps::probe();
        self.0.store(caps.bits() | Self::DONE, Ordering::Release);
        caps
    }
}

const _: () = assert!(HardwareCaps::all().bits() & Probed::DONE == 0, "DONE is no capability");

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn probe_cpu() -> HardwareCaps {
    let mut caps = HardwareCaps::empty();
    if std::arch::is_x86_feature_detected!("aes") {
        caps.insert(HardwareCaps::AES);
    }
    if std::arch::is_x86_feature_detected!("pclmulqdq") {
        caps.insert(HardwareCaps::PCLMUL);
    }
    if std::arch::is_x86_feature_detected!("avx2") {
        caps.insert(HardwareCaps::AVX2);
    }
    if std::arch::is_x86_feature_detected!("avx512f")
        && std::arch::is_x86_feature_detected!("avx512vl")
        && std::arch::is_x86_feature_detected!("avx512bw")
    {
        caps.insert(HardwareCaps::AVX512);
    }
    if std::arch::is_x86_feature_detected!("sha") {
        caps.insert(HardwareCaps::SHA2);
    }
    caps
}

#[cfg(target_arch = "aarch64")]
fn probe_cpu() -> HardwareCaps {
    let mut caps = HardwareCaps::empty();
    if std::arch::is_aarch64_feature_detected!("aes") {
        caps.insert(HardwareCaps::AES);
    }
    if std::arch::is_aarch64_feature_detected!("pmull") {
        caps.insert(HardwareCaps::PCLMUL);
    }
    if std::arch::is_aarch64_feature_detected!("neon") {
        caps.insert(HardwareCaps::NEON);
    }
    if std::arch::is_aarch64_feature_detected!("sha2") {
        caps.insert(HardwareCaps::SHA2);
    }
    caps
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
const fn probe_cpu() -> HardwareCaps {
    HardwareCaps::empty()
}

#[cfg(all(target_os = "linux", not(miri)))]
fn probe_linux() -> HardwareCaps {
    let mut caps = HardwareCaps::empty();

    if crate::sys::unix::ulp_attaches(b"tls") {
        caps.insert(HardwareCaps::KTLS);
    }
    if dma_heap_opens(std::path::Path::new("/dev/dma_heap")) {
        caps.insert(HardwareCaps::DMA_HEAP);
    }
    if dir_has_usable_entry(std::path::Path::new("/sys/class/infiniband")) {
        caps.insert(HardwareCaps::RDMA);
    }

    caps
}

#[cfg(not(all(target_os = "linux", not(miri))))]
const fn probe_linux() -> HardwareCaps {
    HardwareCaps::empty()
}

#[cfg(all(target_os = "linux", not(miri)))]
fn dir_has_usable_entry(path: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(path) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        if is_usable_entry_name(entry.file_name().as_encoded_bytes()) {
            return true;
        }
    }
    false
}

/// Whether some heap under `dir` opens for reading and writing, as an
/// allocation would need. Nothing is allocated.
#[cfg(all(target_os = "linux", not(miri)))]
fn dma_heap_opens(dir: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        is_usable_entry_name(entry.file_name().as_encoded_bytes())
            && std::fs::OpenOptions::new().read(true).write(true).open(entry.path()).is_ok()
    })
}

/// Returns `true` if `name` is a non-empty entry name other than `.` or `..`.
#[cfg_attr(
    not(any(all(target_os = "linux", not(miri)), test, kani)),
    expect(dead_code, reason = "only Linux probes use the entry filter outside tests and proofs")
)]
#[must_use]
pub(crate) const fn is_usable_entry_name(name: &[u8]) -> bool {
    !name.is_empty() && !matches!(name, b"." | b"..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probe_is_taken_once_and_kept() {
        let probed = Probed::new();
        let first = probed.get();
        assert_eq!(first, HardwareCaps::probe());
        assert_eq!(probed.0.load(Ordering::Relaxed), first.bits() | Probed::DONE);
        assert_eq!(probed.get(), first, "the kept answer");
        // A kept answer is returned as it is, without probing again.
        let kept = Probed(AtomicU32::new(HardwareCaps::RDMA.bits() | Probed::DONE));
        assert_eq!(kept.get(), HardwareCaps::RDMA);
        // An empty answer is kept too: `DONE` tells it from no probe.
        let none = Probed(AtomicU32::new(Probed::DONE));
        assert_eq!(none.get(), HardwareCaps::empty());
    }

    #[test]
    fn probe_runs_without_error_and_stays_consistent() {
        let caps = HardwareCaps::probe();
        assert!(HardwareCaps::all().contains(caps));
        assert_eq!(caps.prefers_aes_gcm(), caps.contains(HardwareCaps::AES | HardwareCaps::PCLMUL));
        assert_eq!(
            caps.has_simd(),
            caps.intersects(HardwareCaps::AVX2 | HardwareCaps::AVX512 | HardwareCaps::NEON)
        );
    }

    #[test]
    fn prefers_aes_gcm_requires_both_aes_and_pclmul() {
        assert!(!HardwareCaps::empty().prefers_aes_gcm());
        assert!(!HardwareCaps::AES.prefers_aes_gcm());
        assert!(!HardwareCaps::PCLMUL.prefers_aes_gcm());
        assert!(!(HardwareCaps::AES | HardwareCaps::AVX2 | HardwareCaps::SHA2).prefers_aes_gcm());
        assert!((HardwareCaps::AES | HardwareCaps::PCLMUL).prefers_aes_gcm());
        assert!(
            (HardwareCaps::AES | HardwareCaps::PCLMUL | HardwareCaps::AVX512).prefers_aes_gcm()
        );
    }

    #[test]
    fn has_simd_covers_avx2_avx512_and_neon_only() {
        assert!(!HardwareCaps::empty().has_simd());
        assert!(!(HardwareCaps::AES | HardwareCaps::PCLMUL | HardwareCaps::SHA2).has_simd());
        assert!(!(HardwareCaps::KTLS | HardwareCaps::DMA_HEAP | HardwareCaps::RDMA).has_simd());
        assert!(HardwareCaps::AVX2.has_simd());
        assert!(HardwareCaps::AVX512.has_simd());
        assert!(HardwareCaps::NEON.has_simd());
        assert!((HardwareCaps::AVX2 | HardwareCaps::NEON).has_simd());
    }

    #[test]
    fn usable_entry_name_filters_empty_and_dot_entries() {
        assert!(!is_usable_entry_name(b""));
        assert!(!is_usable_entry_name(b"."));
        assert!(!is_usable_entry_name(b".."));
        assert!(is_usable_entry_name(b"mlx5_0"));
        assert!(is_usable_entry_name(b".hidden"));
        assert!([b".".as_slice(), b"irdma0".as_slice()].into_iter().any(is_usable_entry_name));
        assert!(
            ![b"".as_slice(), b".".as_slice(), b"..".as_slice()]
                .into_iter()
                .any(is_usable_entry_name)
        );
    }
}

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
mod proofs {
    use super::*;

    /// `from_bits_truncate` masks out every unknown bit and preserves every
    /// known flag bit over all `u32` inputs.
    #[kani::proof]
    fn from_bits_truncate_preserves_known_bits_only() {
        let raw: u32 = kani::any();
        let caps = HardwareCaps::from_bits_truncate(raw);
        assert!(HardwareCaps::all().contains(caps));
        assert_eq!(caps.bits(), raw & HardwareCaps::all().bits());
        assert_eq!(HardwareCaps::from_bits(caps.bits()), Some(caps));
    }

    /// `prefers_aes_gcm` holds for arbitrary flag sets if and only if both
    /// `AES` and `PCLMUL` are set.
    #[kani::proof]
    fn prefers_aes_gcm_iff_aes_and_pclmul() {
        let raw: u32 = kani::any();
        let caps = HardwareCaps::from_bits_truncate(raw);
        assert_eq!(
            caps.prefers_aes_gcm(),
            caps.contains(HardwareCaps::AES) && caps.contains(HardwareCaps::PCLMUL)
        );
    }

    /// `has_simd` matches its constituent flags over all `u32` inputs.
    #[kani::proof]
    fn has_simd_matches_constituent_flags() {
        let raw: u32 = kani::any();
        let caps = HardwareCaps::from_bits_truncate(raw);
        assert_eq!(
            caps.has_simd(),
            caps.contains(HardwareCaps::AVX2)
                || caps.contains(HardwareCaps::AVX512)
                || caps.contains(HardwareCaps::NEON)
        );
    }
}
