//! Work the CPU does on memory the engine holds: today, the copy between
//! two buffers that a `Transfer` lowers to ([`MemCopy`]), run `Inline` up
//! to [`INLINE_COPY_MAX`] bytes and above it on rayon's global pool
//! (`CpuBound`, `rayon` feature), split across its threads, or on the
//! blocking pool without it.
//!
//! The engine passes only raw addresses here, as it does to the kernel: a
//! [`KernelSource`] never becomes a slice (AGENTS §9). What makes the
//! loads and stores sound is checked once, when the copy is described
//! ([`MemCopy::new`]): the source answers [`CpuView::Read`] or better, the
//! destination [`CpuView::ReadWrite`], and both are long enough. The
//! engine then holds both buffers, distinct, until the copy's event is
//! taken, as it does a buffer the kernel reaches.
#![allow(
    unsafe_code,
    reason = "copies between raw addresses of in-flight buffers the engine holds; every block carries a SAFETY comment"
)]

use crate::buf::{CpuView, IoBuf, KernelSource};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::state::Unsubmitted;
use crate::sys::RawBuf;

/// Largest copy run `Inline`, during `submit`; larger ones go to a backend
/// that does not stall the engine's thread. An estimate until measured
/// (AGENTS §15).
pub(crate) const INLINE_COPY_MAX: u32 = 4 * 1024;

/// Largest AEAD / TLS record payload (bytes) run `Inline` during `submit`;
/// larger ones go to `CpuBound` (`rayon` feature) or `BlockingPool`. Measured
/// on Linux `x86_64` release builds (`measure_crypto_dispatch_thresholds` in
/// `docs/architecture.md`): up to 4 KiB stays inline (~3.5 us/op
/// or less), while 8 KiB+ crosses over in favor of worker offload.
#[cfg(feature = "crypto")]
pub(crate) const INLINE_AEAD_MAX: u32 = 4 * 1024;

/// Largest SHA-2 hash payload (bytes) run `Inline` during `submit`; larger
/// ones go to `CpuBound` (`rayon` feature) or `BlockingPool`. Software SHA-256
/// crosses over above 1 KiB (2.2x–5.0x speedup on `CpuBound` at 2–64 KiB).
#[cfg(feature = "crypto")]
pub(crate) const INLINE_HASH_MAX: u32 = 1024;

/// A copy of `len` bytes from one buffer into another, checked: only
/// [`MemCopy::new`] makes one, and `split` divides one into pieces, each a
/// sub-range of both checked ranges, disjoint from the other piece.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MemCopy {
    /// `len` bytes the CPU may load.
    from: RawBuf,
    /// `len` bytes the CPU may store to.
    to: RawBuf,
}

impl MemCopy {
    /// The copy of `len` bytes from `from` into `to`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `len` exceeds `from`'s `len` or `to`'s
    /// capacity, or the CPU may not load `from` or store to `to`
    /// ([`KernelSource::cpu_view`]).
    pub(crate) fn new<S: KernelSource>(
        from: &IoBuf<S, Unsubmitted>,
        to: &IoBuf<S, Unsubmitted>,
        len: u32,
    ) -> Result<Self, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let loads = matches!(from.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        let stores = matches!(to.cpu_view(), CpuView::ReadWrite);
        (loads && stores).ok_or_else(invalid)?;
        let (source, _, filled) = from.raw_parts();
        let (sink, capacity, _) = to.raw_parts();
        let wanted = usize_from(len);
        (wanted <= filled && wanted <= capacity).ok_or_else(invalid)?;
        Ok(Self { from: RawBuf::new(source, wanted), to: RawBuf::new(sink, wanted) })
    }

    /// The bytes it copies.
    pub(crate) const fn len(self) -> u32 {
        self.from.len
    }

    /// The first `low` bytes and the rest, as two copies.
    #[cfg(feature = "rayon")]
    fn split(self, low: u32) -> Option<(Self, Self)> {
        let high = self.len().checked_sub(low)?;
        let head = Self { from: self.from.subrange(0, low)?, to: self.to.subrange(0, low)? };
        let tail = Self { from: self.from.subrange(low, high)?, to: self.to.subrange(low, high)? };
        Some((head, tail))
    }

    /// Copies the bytes, and returns how many.
    pub(crate) const fn run(self) -> u32 {
        // SAFETY: `new` checked that the CPU may load `len` bytes at
        // `from` and store `len` bytes at `to` (`cpu_view`, both lengths),
        // and a piece from `split` lies inside those ranges, apart from the
        // other piece, which may run at the same time; the two buffers are
        // distinct, and a `KernelSource`'s memory lies
        // in no other allocation, so the ranges are disjoint; the engine
        // holds both, untouched, until this copy's event is taken, which is
        // after this call.
        unsafe { copy(self.from, self.to) }
    }
}

// SAFETY: a copy names two ranges of buffers the engine holds, untouched,
// until its event is taken (`MemCopy::run`); the `KernelSource` contract
// lets their addresses be used from any thread. The pool's workers and
// rayon's threads run it there.
unsafe impl Send for MemCopy {}

/// Copies `from.len` bytes from `from` into `to`, and returns that count.
///
/// # Safety
///
/// For the whole call: `from.len` bytes at `from.ptr` may be loaded by the
/// CPU and nothing writes them; `from.len` bytes at `to.ptr` may be stored
/// to and nothing else reaches them; the two ranges do not overlap.
const unsafe fn copy(from: RawBuf, to: RawBuf) -> u32 {
    // SAFETY: the caller's contract: `from.len` bytes are loadable at
    // `from`, storable at `to`, and the two ranges are disjoint.
    unsafe {
        core::ptr::copy_nonoverlapping(from.ptr.as_ptr(), to.ptr.as_ptr(), usize_from(from.len));
    }
    from.len
}

/// The two halves a copy of `len` bytes splits into: equal, or the second
/// one byte longer, together exactly `len`.
#[cfg(any(feature = "rayon", kani))]
const fn halves(len: u32) -> (u32, u32) {
    let low = len / 2;
    (low, len.abs_diff(low))
}

/// Checked crypto request borrowing the operation's `Arc` key/cipher and AAD
/// for `submit`, convertible into a `'static` [`CpuCrypto`] job when offloaded
/// to `CpuBound` or `BlockingPool`.
#[cfg(feature = "crypto")]
#[derive(Debug, Clone, Copy)]
pub(crate) enum CryptoRequest<'a> {
    AeadSeal {
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: [u8; crate::crypto::AEAD_NONCE_LEN],
        aad: &'a [u8],
        src: RawBuf,
        dst: RawBuf,
    },
    AeadOpen {
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: [u8; crate::crypto::AEAD_NONCE_LEN],
        aad: &'a [u8],
        src: RawBuf,
        dst: RawBuf,
    },
    Hash {
        algorithm: crate::crypto::HashAlgorithm,
        buf: RawBuf,
    },
    TlsSealRecord {
        cipher: &'a alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        content_type: crate::net::TlsContentType,
        src: RawBuf,
        dst: RawBuf,
    },
    TlsOpenRecord {
        cipher: &'a alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        wire: RawBuf,
        dst: RawBuf,
    },
}

/// Owned `'static` crypto job for `CpuBound` and `BlockingPool`.
#[cfg(feature = "crypto")]
#[derive(Debug)]
pub(crate) enum CpuCrypto {
    AeadSeal {
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: [u8; crate::crypto::AEAD_NONCE_LEN],
        aad: crate::crypto::AeadAad,
        src: RawBuf,
        dst: RawBuf,
    },
    AeadOpen {
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: [u8; crate::crypto::AEAD_NONCE_LEN],
        aad: crate::crypto::AeadAad,
        src: RawBuf,
        dst: RawBuf,
    },
    Hash {
        algorithm: crate::crypto::HashAlgorithm,
        buf: RawBuf,
    },
    TlsSealRecord {
        cipher: alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        content_type: crate::net::TlsContentType,
        src: RawBuf,
        dst: RawBuf,
    },
    TlsOpenRecord {
        cipher: alloc::sync::Arc<crate::crypto::TlsRecordCipher>,
        wire: RawBuf,
        dst: RawBuf,
    },
}

// SAFETY: `CpuCrypto` names raw slices of in-flight buffers owned by the engine
// until its terminal event is taken (`KernelSource` permits cross-thread access),
// alongside `Send + Sync` `Arc<AeadKey>` / `Arc<TlsRecordCipher>`.
#[cfg(feature = "crypto")]
unsafe impl Send for CpuCrypto {}

#[cfg(feature = "crypto")]
impl CryptoRequest<'_> {
    /// Validates `src` and `dst` CPU views and lengths for `AeadSeal`.
    pub(crate) fn aead_seal<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: [u8; crate::crypto::AEAD_NONCE_LEN],
        aad: &'a [u8],
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let loads = matches!(src.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        let stores = matches!(dst.cpu_view(), CpuView::ReadWrite);
        (loads && stores).ok_or_else(invalid)?;
        let (src_ptr, _, src_len) = src.raw_parts();
        let (dst_ptr, dst_cap, _) = dst.raw_parts();
        (src_len <= crate::crypto::AEAD_MAX_PLAINTEXT_LEN).ok_or_else(invalid)?;
        let needed = src_len.checked_add(crate::crypto::AEAD_TAG_LEN).ok_or_else(invalid)?;
        (dst_cap >= needed).ok_or_else(invalid)?;
        Ok(CryptoRequest::AeadSeal {
            key,
            nonce,
            aad,
            src: RawBuf::new(src_ptr, src_len),
            dst: RawBuf::new(dst_ptr, needed),
        })
    }

    /// Validates `src` and `dst` CPU views and lengths for `AeadOpen`.
    pub(crate) fn aead_open<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: [u8; crate::crypto::AEAD_NONCE_LEN],
        aad: &'a [u8],
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let loads = matches!(src.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        let stores = matches!(dst.cpu_view(), CpuView::ReadWrite);
        (loads && stores).ok_or_else(invalid)?;
        let (src_ptr, _, src_len) = src.raw_parts();
        let (dst_ptr, dst_cap, _) = dst.raw_parts();
        let pt_len = src_len.checked_sub(crate::crypto::AEAD_TAG_LEN).ok_or_else(invalid)?;
        (pt_len <= crate::crypto::AEAD_MAX_PLAINTEXT_LEN && dst_cap >= pt_len)
            .ok_or_else(invalid)?;
        Ok(CryptoRequest::AeadOpen {
            key,
            nonce,
            aad,
            src: RawBuf::new(src_ptr, src_len),
            dst: RawBuf::new(dst_ptr, pt_len),
        })
    }

    /// Validates `buf` CPU read view for `Hash`.
    pub(crate) fn hash<S: KernelSource>(
        algorithm: crate::crypto::HashAlgorithm,
        buf: &IoBuf<S, Unsubmitted>,
    ) -> Result<Self, Error> {
        let loads = matches!(buf.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        loads.ok_or(Error::new(ErrorKind::InvalidInput))?;
        let (ptr, _, len) = buf.raw_parts();
        Ok(Self::Hash { algorithm, buf: RawBuf::new(ptr, len) })
    }

    /// Payload size in bytes used to decide `Inline` vs `CpuBound`/`BlockingPool`.
    pub(crate) const fn workload_len(self) -> u32 {
        match self {
            Self::AeadSeal { src, .. }
            | Self::AeadOpen { src, .. }
            | Self::TlsSealRecord { src, .. } => src.len,
            Self::Hash { buf, .. } => buf.len,
            Self::TlsOpenRecord { wire, .. } => wire.len,
        }
    }

    /// Maximum payload size run `Inline` for this crypto operation.
    pub(crate) const fn inline_limit(self) -> u32 {
        match self {
            Self::Hash { .. } => INLINE_HASH_MAX,
            Self::AeadSeal { .. }
            | Self::AeadOpen { .. }
            | Self::TlsSealRecord { .. }
            | Self::TlsOpenRecord { .. } => INLINE_AEAD_MAX,
        }
    }

    /// Whether this operation stays on `Inline` (`true`) or offloads to
    /// `CpuBound` / `BlockingPool` (`false`).
    pub(crate) const fn fits_inline(self) -> bool {
        self.workload_len() <= self.inline_limit()
    }

    /// Operation kind for backend routing.
    pub(crate) const fn kind(self) -> crate::op::SyscallOpKind {
        match self {
            Self::AeadSeal { .. } | Self::TlsSealRecord { .. } => {
                crate::op::SyscallOpKind::AeadEncrypt
            }
            Self::AeadOpen { .. } | Self::TlsOpenRecord { .. } => {
                crate::op::SyscallOpKind::AeadDecrypt
            }
            Self::Hash { .. } => crate::op::SyscallOpKind::Hash,
        }
    }

    /// Executes the crypto operation synchronously and builds its terminal `Event`.
    pub(crate) fn run(self, cookie: crate::cookie::CompletionCookie) -> crate::sys::Event {
        match self {
            Self::AeadSeal { key, nonce, aad, src, dst } => {
                // SAFETY: `aead_seal` validated CPU read access for `src`,
                // exclusive CPU write access for `dst`, and distinct engine-owned buffers.
                let res = unsafe { run_aead_seal(key, &nonce, aad, src, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::AeadOpen { key, nonce, aad, src, dst } => {
                // SAFETY: `aead_open` validated CPU read access for `src`,
                // exclusive CPU write access for `dst`, and distinct engine-owned buffers.
                let res = unsafe { run_aead_open(key, &nonce, aad, src, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::Hash { algorithm, buf } => {
                // SAFETY: `hash` validated CPU read access for `buf` held by the engine.
                let digest = unsafe { run_hash(algorithm, buf) };
                let mut event = crate::sys::Event::new(cookie, Ok(buf.len));
                event.digest = Some(digest);
                event
            }
            Self::TlsSealRecord { cipher, content_type, src, dst } => {
                // SAFETY: engine validated readable `src` and exclusive writable handoff `dst`.
                let res = unsafe { run_tls_seal(cipher, content_type, src, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::TlsOpenRecord { cipher, wire, dst } => {
                // SAFETY: engine owns private writable `wire` handoff and exclusive writable `dst`.
                match unsafe { run_tls_open(cipher, wire, dst) } {
                    Ok((len, content_type)) => {
                        let mut event = crate::sys::Event::new(cookie, Ok(len));
                        event.tls_record_type = Some(content_type);
                        event
                    }
                    Err(err) => crate::sys::Event::new(cookie, Err(err)),
                }
            }
        }
    }

    /// Clones `Arc` handles and copies inline AAD into a `'static` [`CpuCrypto`].
    pub(crate) fn into_owned(self) -> Result<CpuCrypto, Error> {
        Ok(match self {
            Self::AeadSeal { key, nonce, aad, src, dst } => CpuCrypto::AeadSeal {
                key: alloc::sync::Arc::clone(key),
                nonce,
                aad: crate::crypto::AeadAad::from_slice(aad)?,
                src,
                dst,
            },
            Self::AeadOpen { key, nonce, aad, src, dst } => CpuCrypto::AeadOpen {
                key: alloc::sync::Arc::clone(key),
                nonce,
                aad: crate::crypto::AeadAad::from_slice(aad)?,
                src,
                dst,
            },
            Self::Hash { algorithm, buf } => CpuCrypto::Hash { algorithm, buf },
            Self::TlsSealRecord { cipher, content_type, src, dst } => CpuCrypto::TlsSealRecord {
                cipher: alloc::sync::Arc::clone(cipher),
                content_type,
                src,
                dst,
            },
            Self::TlsOpenRecord { cipher, wire, dst } => {
                CpuCrypto::TlsOpenRecord { cipher: alloc::sync::Arc::clone(cipher), wire, dst }
            }
        })
    }
}

#[cfg(feature = "crypto")]
impl CpuCrypto {
    /// Runs the owned crypto job on a worker or Rayon thread and builds its `Event`.
    pub(crate) fn run(&self, cookie: crate::cookie::CompletionCookie) -> crate::sys::Event {
        let req = match self {
            Self::AeadSeal { key, nonce, aad, src, dst } => CryptoRequest::AeadSeal {
                key,
                nonce: *nonce,
                aad: aad.as_bytes(),
                src: *src,
                dst: *dst,
            },
            Self::AeadOpen { key, nonce, aad, src, dst } => CryptoRequest::AeadOpen {
                key,
                nonce: *nonce,
                aad: aad.as_bytes(),
                src: *src,
                dst: *dst,
            },
            Self::Hash { algorithm, buf } => {
                CryptoRequest::Hash { algorithm: *algorithm, buf: *buf }
            }
            Self::TlsSealRecord { cipher, content_type, src, dst } => {
                CryptoRequest::TlsSealRecord {
                    cipher,
                    content_type: *content_type,
                    src: *src,
                    dst: *dst,
                }
            }
            Self::TlsOpenRecord { cipher, wire, dst } => {
                CryptoRequest::TlsOpenRecord { cipher, wire: *wire, dst: *dst }
            }
        };
        req.run(cookie)
    }
}

/// # Safety
/// `src` is valid for CPU reads of `src.len` initialised bytes, `dst` is
/// exclusively writable for `dst.len` (possibly uninitialised) bytes, and the
/// two ranges are disjoint.
#[cfg(feature = "crypto")]
unsafe fn run_aead_seal(
    key: &crate::crypto::AeadKey,
    nonce: &[u8; crate::crypto::AEAD_NONCE_LEN],
    aad: &[u8],
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `src` is readable and initialised for `src.len` bytes.
    let pt = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable for `dst.len`
    // bytes; `MaybeUninit<u8>` requires no prior initialisation.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::aead_seal_uninit(key, nonce, aad, pt, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `src` is valid for CPU reads of `src.len` initialised bytes, `dst` is
/// exclusively writable for `dst.len` (possibly uninitialised) bytes, and the
/// two ranges are disjoint.
#[cfg(feature = "crypto")]
unsafe fn run_aead_open(
    key: &crate::crypto::AeadKey,
    nonce: &[u8; crate::crypto::AEAD_NONCE_LEN],
    aad: &[u8],
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `src` is readable and initialised for `src.len` bytes.
    let ct = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable for `dst.len`
    // bytes; `MaybeUninit<u8>` requires no prior initialisation.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::aead_open_uninit(key, nonce, aad, ct, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `buf` is valid for CPU reads of `buf.len` initialised bytes.
#[cfg(feature = "crypto")]
unsafe fn run_hash(algorithm: crate::crypto::HashAlgorithm, buf: RawBuf) -> crate::crypto::Digest {
    // SAFETY: caller guarantees `buf` is readable and initialised for `buf.len` bytes.
    let data = unsafe { core::slice::from_raw_parts(buf.ptr.as_ptr(), usize_from(buf.len)) };
    crate::crypto::hash(algorithm, data)
}

/// # Safety
/// `src` is valid for CPU reads of `src.len` initialised bytes, `dst` is
/// exclusively writable for `dst.len` (possibly uninitialised) bytes, and the
/// two ranges are disjoint.
#[cfg(feature = "crypto")]
unsafe fn run_tls_seal(
    cipher: &crate::crypto::TlsRecordCipher,
    content_type: crate::net::TlsContentType,
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    use core::mem::MaybeUninit;

    let pt_len = usize_from(src.len);
    let wire_len = crate::crypto::tls13_wire_len(pt_len)?;
    (usize_from(dst.len) >= wire_len).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let inner_len = pt_len.checked_add(1).ok_or(Error::new(ErrorKind::InvalidInput))?;
    let base = dst.ptr.as_ptr();
    // SAFETY: `TLS_HEADER_LEN <= wire_len <= dst.len`, so `base + TLS_HEADER_LEN`
    // stays within `dst`.
    let body_ptr = unsafe { base.add(crate::crypto::TLS_HEADER_LEN) };
    // SAFETY: `src` and `dst` are disjoint; `pt_len` bytes are readable at `src`
    // and exclusively writable at `body_ptr`.
    unsafe { core::ptr::copy_nonoverlapping(src.ptr.as_ptr(), body_ptr, pt_len) };
    // SAFETY: `pt_len < inner_len`, so `body_ptr + pt_len` lies inside `dst`.
    let type_ptr = unsafe { body_ptr.add(pt_len) };
    // SAFETY: `type_ptr` is uniquely writable inside `dst`.
    unsafe { type_ptr.write(content_type.as_byte()) };
    // SAFETY: `TLS_HEADER_LEN + inner_len <= wire_len <= dst.len`, so
    // `body_ptr + inner_len` lies within `dst`.
    let tag_ptr = unsafe { body_ptr.add(inner_len) };
    // SAFETY: `base..body_ptr` is uniquely writable as `MaybeUninit<u8>` and
    // disjoint from `ct_in_place` and `tag_dst`.
    let hdr_dst = unsafe {
        core::slice::from_raw_parts_mut(
            base.cast::<MaybeUninit<u8>>(),
            crate::crypto::TLS_HEADER_LEN,
        )
    };
    // SAFETY: `body_ptr..tag_ptr` (`inner_len` bytes) was just initialised above
    // (`pt` + `content_type`) and is disjoint from `hdr_dst` and `tag_dst`.
    let ct_in_place = unsafe { core::slice::from_raw_parts_mut(body_ptr, inner_len) };
    // SAFETY: `tag_ptr..base+wire_len` (`AEAD_TAG_LEN` bytes) is uniquely
    // writable as `MaybeUninit<u8>` and disjoint from `hdr_dst` and `ct_in_place`.
    let tag_dst = unsafe {
        core::slice::from_raw_parts_mut(
            tag_ptr.cast::<MaybeUninit<u8>>(),
            crate::crypto::AEAD_TAG_LEN,
        )
    };
    let written = cipher.seal_record_parts(pt_len, hdr_dst, ct_in_place, tag_dst)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `wire` is an exclusively writable, initialised private handoff buffer of
/// `wire.len` bytes, `dst` is exclusively writable for `dst.len` (possibly
/// uninitialised) bytes, and they are disjoint.
#[cfg(feature = "crypto")]
unsafe fn run_tls_open(
    cipher: &crate::crypto::TlsRecordCipher,
    wire: RawBuf,
    dst: RawBuf,
) -> Result<(u32, crate::net::TlsContentType), Error> {
    // SAFETY: caller guarantees `wire` is exclusively writable and initialised
    // for `wire.len` bytes (filled by the preceding receive).
    let scratch =
        unsafe { core::slice::from_raw_parts_mut(wire.ptr.as_ptr(), usize_from(wire.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable for `dst.len`
    // bytes; `MaybeUninit<u8>` requires no prior initialisation.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let (written, content_type) = cipher.open_record_from_scratch_uninit(scratch, out)?;
    let len = u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    Ok((len, content_type))
}

#[cfg(feature = "rayon")]
pub(crate) use parallel::{CpuPool, CpuSpawner, start_pool};

/// Without `rayon` there is no `CpuBound` side: the engine's is always
/// `None`, and its uses compile unchanged.
#[cfg(not(feature = "rayon"))]
#[derive(Debug)]
pub(crate) struct CpuPool<'env>(core::convert::Infallible, core::marker::PhantomData<&'env ()>);

#[cfg(not(feature = "rayon"))]
impl CpuPool<'_> {
    pub(crate) const fn results(&self) -> &crossbeam_channel::Receiver<crate::sys::Event> {
        match self.0 {}
    }

    pub(crate) const fn received(
        &mut self,
        _event: crate::sys::Event,
        _out: &mut alloc::collections::VecDeque<crate::sys::Event>,
    ) {
        match self.0 {}
    }
}

#[cfg(not(feature = "rayon"))]
impl crate::sys::Driver for CpuPool<'_> {
    fn backend(&self) -> crate::backend::Backend {
        match self.0 {}
    }

    fn supports(&self, _kind: crate::op::SyscallOpKind) -> bool {
        match self.0 {}
    }

    fn start(
        &mut self,
        _cookie: crate::cookie::CompletionCookie,
        _request: &crate::sys::Request<'_>,
    ) -> crate::sys::Start {
        match self.0 {}
    }

    fn cancel(&mut self, _cookie: crate::cookie::CompletionCookie) {
        match self.0 {}
    }

    fn poll(
        &mut self,
        _out: &mut alloc::collections::VecDeque<crate::sys::Event>,
        _wait: crate::sys::Wait,
    ) -> Result<(), Error> {
        match self.0 {}
    }
}

/// `CpuBound`: copies run on rayon's global pool, which every engine of the
/// process shares.
#[cfg(feature = "rayon")]
#[cfg_attr(
    not(test),
    expect(unused_attributes, reason = "base path for the test-only child module")
)]
#[path = "."]
mod parallel {
    use alloc::collections::VecDeque;
    use core::panic::AssertUnwindSafe;
    use portable_atomic::{AtomicBool, Ordering};
    use std::panic::catch_unwind;

    use crossbeam_channel::{Receiver, Sender};

    use super::{INLINE_COPY_MAX, MemCopy, halves};
    use crate::backend::Backend;
    use crate::cookie::CompletionCookie;
    use crate::coverage::{self, Os};
    use crate::engine::RemoteShared;
    use crate::error::{Error, ErrorKind};
    use crate::op::SyscallOpKind;
    use crate::sys::{Driver, Event, Moved, Request, Start, Wait};

    /// Largest piece one rayon task copies; larger copies split in halves
    /// until each piece fits. An estimate until measured (AGENTS §15).
    const CHUNK: u32 = 64 * 1024;

    /// Starts rayon's global pool, or adopts the one already running, once
    /// for every engine: `started` is the `ProcessControlBlock`'s.
    ///
    /// `build_global` fails with no `source` when a global pool was
    /// already set up: by the caller, or by another engine at the same
    /// time (rayon's `Once` makes it wait for that one). Its I/O error is
    /// a failure to start threads. A first attempt that failed also
    /// consumes the `Once`, so a later one reports "already initialized"
    /// with no pool behind it; asking the pool its size tells, since
    /// rayon panics there instead of starting one.
    ///
    /// # Errors
    ///
    /// The I/O error that kept rayon's threads from starting, or
    /// [`ErrorKind::Other`] if an earlier attempt left no pool.
    pub(crate) fn start_pool(started: &AtomicBool) -> Result<(), Error> {
        // Acquire pairs with the Release store below.
        if started.load(Ordering::Acquire) {
            return Ok(());
        }
        if let Err(error) = rayon::ThreadPoolBuilder::new().build_global() {
            let io = core::error::Error::source(&error)
                .and_then(|source| source.downcast_ref::<std::io::Error>());
            if let Some(io) = io {
                // Copy the raw code, or the kind, without allocating a message.
                let copy = io.raw_os_error().map_or_else(
                    || std::io::Error::from(io.kind()),
                    std::io::Error::from_raw_os_error,
                );
                return Err(Error::from(copy));
            }
            catch_unwind(rayon::current_num_threads).map_err(|_| Error::new(ErrorKind::Other))?;
        }
        started.store(true, Ordering::Release);
        Ok(())
    }

    /// Copies `copy`, in halves on rayon's threads while it is larger than
    /// [`CHUNK`].
    fn run_parallel(copy: MemCopy) {
        let (low, _) = halves(copy.len());
        match copy.split(low) {
            Some((head, tail)) if copy.len() > CHUNK => {
                rayon::join(move || run_parallel(head), move || run_parallel(tail));
            }
            _ => {
                copy.run();
            }
        }
    }

    /// A rayon task: copies, posts the event, then wakes the engine.
    fn copy_and_post(
        copy: MemCopy,
        cookie: CompletionCookie,
        done: &Sender<Event>,
        remote: &RemoteShared,
    ) {
        let event = match catch_unwind(AssertUnwindSafe(|| run_parallel(copy))) {
            Ok(()) => Event::new(cookie, Ok(copy.len())),
            // A piece panicked: nobody knows what was copied.
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
        // Post, then notify (AGENTS §11): the engine resets its notifier
        // before reading the channel. Disconnected: the engine is gone.
        if done.send(event).is_ok() {
            remote.notify();
        }
    }

    /// Scoped task spawner for [`CpuPool`], borrowing the result channel
    /// sender and engine wakeup state from outside `rayon::in_place_scope`.
    pub(crate) struct CpuSpawner<'a, 'scope> {
        scope: &'a rayon::Scope<'scope>,
        done: &'scope Sender<Event>,
        remote: &'scope RemoteShared,
    }

    impl core::fmt::Debug for CpuSpawner<'_, '_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("CpuSpawner").finish_non_exhaustive()
        }
    }

    impl<'a, 'scope> CpuSpawner<'a, 'scope> {
        /// Creates a spawner bound to `scope`, borrowing `done` and `remote`.
        pub(crate) const fn new(
            scope: &'a rayon::Scope<'scope>,
            done: &'scope Sender<Event>,
            remote: &'scope RemoteShared,
        ) -> Self {
            Self { scope, done, remote }
        }
    }

    pub(crate) trait CpuScope: core::fmt::Debug {
        fn spawn_copy(&self, copy: MemCopy, cookie: CompletionCookie);
        #[cfg(feature = "crypto")]
        fn spawn_crypto(&self, job: super::CpuCrypto, cookie: CompletionCookie);
    }

    impl CpuScope for CpuSpawner<'_, '_> {
        fn spawn_copy(&self, copy: MemCopy, cookie: CompletionCookie) {
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| copy_and_post(copy, cookie, done, remote));
        }

        #[cfg(feature = "crypto")]
        fn spawn_crypto(&self, job: super::CpuCrypto, cookie: CompletionCookie) {
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| crypto_and_post(&job, cookie, done, remote));
        }
    }

    /// The engine's side of `CpuBound`.
    ///
    /// Tasks run inside `rayon::in_place_scope`, borrowing the result
    /// channel sender and [`RemoteShared`] instead of cloning handles per
    /// submit. `Drop` still waits for outstanding results before the
    /// engine's buffers leave scope, and `in_place_scope` joins every task
    /// before returning.
    #[derive(Debug)]
    pub(crate) struct CpuPool<'env> {
        spawner: &'env dyn CpuScope,
        results: Receiver<Event>,
        /// Copies started whose event this side has not received.
        outstanding: usize,
    }

    impl<'env> CpuPool<'env> {
        /// A side dispatching into `spawner` and receiving events on `results`.
        pub(crate) const fn new(spawner: &'env dyn CpuScope, results: Receiver<Event>) -> Self {
            Self { spawner, results, outstanding: 0 }
        }

        /// The channel the copies' events arrive on, for an engine with no
        /// primary to select on.
        pub(crate) const fn results(&self) -> &Receiver<Event> {
            &self.results
        }

        /// Takes `event`, received from [`results`](Self::results).
        pub(crate) fn received(&mut self, event: Event, out: &mut VecDeque<Event>) {
            self.outstanding = self.outstanding.saturating_sub(1);
            out.push_back(event);
        }
    }

    impl Driver for CpuPool<'_> {
        fn backend(&self) -> Backend {
            Backend::CpuBound
        }

        fn supports(&self, kind: SyscallOpKind) -> bool {
            let crypto_ok = cfg!(feature = "crypto")
                || !matches!(
                    kind,
                    SyscallOpKind::AeadEncrypt | SyscallOpKind::AeadDecrypt | SyscallOpKind::Hash
                );
            crypto_ok && coverage::native(Backend::CpuBound, Os::CURRENT).contains(kind)
        }

        fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
            if let Request::MemCopy { copy } = *request
                && copy.len() > INLINE_COPY_MAX
            {
                self.outstanding = self.outstanding.saturating_add(1);
                self.spawner.spawn_copy(copy, cookie);
                return Start::Accepted;
            }
            #[cfg(feature = "crypto")]
            if let Request::Crypto(crypto) = *request
                && !crypto.fits_inline()
            {
                let job = match crypto.into_owned() {
                    Ok(job) => job,
                    Err(err) => return Start::Rejected(err),
                };
                self.outstanding = self.outstanding.saturating_add(1);
                self.spawner.spawn_crypto(job, cookie);
                return Start::Accepted;
            }
            Start::Declined
        }

        /// A copy runs to its end: it is bounded, as `Inline`'s is.
        fn cancel(&mut self, _cookie: CompletionCookie) {}

        fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
            while let Ok(event) = self.results.try_recv() {
                self.received(event, out);
            }
            Ok(())
        }
    }

    #[cfg(feature = "crypto")]
    fn crypto_and_post(
        job: &super::CpuCrypto,
        cookie: CompletionCookie,
        done: &Sender<Event>,
        remote: &RemoteShared,
    ) {
        let event = match catch_unwind(AssertUnwindSafe(|| job.run(cookie))) {
            Ok(event) => event,
            Err(_) => Event {
                moved: Moved::Unknown,
                ..Event::new(cookie, Err(Error::new(ErrorKind::Other)))
            },
        };
        if done.send(event).is_ok() {
            remote.notify();
        }
    }

    impl Drop for CpuPool<'_> {
        /// Waits for every copy whose event the engine has not taken: only
        /// when its drain failed and it leaks the buffers, which may be
        /// borrowed from memory the scope frees once it returns. A copy
        /// always ends, and posts even if it panicked, so this ends.
        fn drop(&mut self) {
            while self.outstanding > 0 && self.results.recv().is_ok() {
                self.outstanding = self.outstanding.saturating_sub(1);
            }
        }
    }

    #[cfg(test)]
    #[path = "../tests/unit/portable/cpu/parallel.rs"]
    mod tests;
}

#[cfg(kani)]
#[path = "../tests/kani/portable/cpu.rs"]
mod proofs;

#[cfg(test)]
#[path = "../tests/unit/portable/cpu.rs"]
mod tests;
