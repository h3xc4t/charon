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

/// Largest compression payload (bytes) run `Inline` during `submit`; larger
/// inputs offload to `CpuBound` (`rayon` feature) or `BlockingPool`.
#[cfg(feature = "compression")]
pub(crate) const INLINE_COMPRESS_MAX: u32 = 2 * 1024;

/// Largest decompression input payload (bytes) run `Inline` during `submit`;
/// larger inputs offload to `CpuBound` or `BlockingPool`.
#[cfg(feature = "compression")]
pub(crate) const INLINE_DECOMPRESS_MAX: u32 = 4 * 1024;

/// Largest non-cryptographic checksum payload (bytes) run `Inline` during
/// `submit`; larger inputs offload to `CpuBound` or `BlockingPool`.
#[cfg(feature = "checksum")]
pub(crate) const INLINE_CHECKSUM_MAX: u32 = 16 * 1024;

/// Largest AEAD / TLS record payload (bytes) run `Inline` during `submit`;
/// larger ones go to `CpuBound` (`rayon` feature) or `BlockingPool`. Measured
/// on Linux `x86_64` release builds (`measure_crypto_dispatch_thresholds` in
/// `docs/architecture.md`): up to 4 KiB stays inline (~3.5 us/op
/// or less), while 8 KiB+ crosses over in favor of worker offload.
#[cfg(feature = "crypto")]
pub(crate) const INLINE_AEAD_MAX: u32 = 4 * 1024;

/// Largest cryptographic hash payload (bytes) run `Inline` during `submit`;
/// larger ones go to `CpuBound` (`rayon` feature) or `BlockingPool`. Software
/// SHA-256 crosses over above 1 KiB (2.2x–5.0x speedup on `CpuBound` at
/// 2–64 KiB).
#[cfg(feature = "crypto")]
pub(crate) const INLINE_HASH_MAX: u32 = 1024;

/// Largest MAC message payload (bytes) run `Inline` during `submit`; larger
/// inputs offload to `CpuBound` or `BlockingPool`.
#[cfg(feature = "crypto")]
pub(crate) const INLINE_MAC_MAX: u32 = 1024;

/// Largest KDF derived output length (bytes) run `Inline` during `submit`;
/// larger outputs offload to `CpuBound` or `BlockingPool`.
#[cfg(feature = "crypto")]
pub(crate) const INLINE_KDF_MAX: u32 = 1024;

/// Returns whether the crate was built with the Cargo feature required to
/// execute `kind`.
pub(crate) const fn supports_feature(kind: crate::op::SyscallOpKind) -> bool {
    use crate::op::SyscallOpKind as K;
    match kind {
        K::Compress | K::Decompress => cfg!(feature = "compression"),
        K::Checksum => cfg!(feature = "checksum"),
        K::AeadEncrypt
        | K::AeadDecrypt
        | K::Hash
        | K::Mac
        | K::Kdf
        | K::Sign
        | K::Verify
        | K::KeyExchange
        | K::AsymmetricSeal
        | K::AsymmetricOpen => cfg!(feature = "crypto"),
        K::Read
        | K::Write
        | K::ReadDirect
        | K::WriteDirect
        | K::Readv
        | K::Writev
        | K::ReadvDirect
        | K::WritevDirect
        | K::Recv
        | K::Send
        | K::SendMsg
        | K::RecvMsg
        | K::SendZeroCopy
        | K::SendMsgZeroCopy
        | K::RecvZeroCopy
        | K::SendHandles
        | K::RecvHandles
        | K::RecvMultishot
        | K::ReadMultishot
        | K::Socket
        | K::Accept
        | K::AcceptMultishot
        | K::Connect
        | K::Bind
        | K::Listen
        | K::Shutdown
        | K::PipeConnect
        | K::PipeDisconnect
        | K::LockFile
        | K::UnlockFile
        | K::SerialControl
        | K::SerialDrain
        | K::SerialWait
        | K::Offload
        | K::I2cControl
        | K::PollReady
        | K::FenceWait
        | K::WatchVnode
        | K::OpenAt
        | K::Close
        | K::Statx
        | K::MkdirAt
        | K::UnlinkAt
        | K::RenameAt
        | K::Truncate
        | K::SymlinkAt
        | K::LinkAt
        | K::FileAdvise
        | K::SyncFileRange
        | K::GetXattr
        | K::SetXattr
        | K::FGetXattr
        | K::FSetXattr
        | K::FsSync
        | K::Fallocate
        | K::Splice
        | K::Tee
        | K::CopyFileRange
        | K::Transfer
        | K::MemCopy
        | K::MemAdvise
        | K::VmCommit
        | K::VmDecommit
        | K::MemMap
        | K::MemUnmap
        | K::Timeout
        | K::LinkTimeout
        | K::SignalWait
        | K::Pipe
        | K::WaitChild
        | K::Spawn
        | K::FutexWait
        | K::FutexWake
        | K::ResolveDns
        | K::RawFcntl
        | K::RawIoctl
        | K::RawUringCmd
        | K::SetOption => true,
    }
}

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

/// Validates CPU read access for `src` and exclusive CPU write access for `dst`.
#[cfg(any(feature = "compression", feature = "crypto"))]
fn check_src_dst<S: KernelSource>(
    src: &IoBuf<S, Unsubmitted>,
    dst: &IoBuf<S, Unsubmitted>,
) -> Result<(RawBuf, RawBuf), Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let loads = matches!(src.cpu_view(), CpuView::Read | CpuView::ReadWrite);
    let stores = matches!(dst.cpu_view(), CpuView::ReadWrite);
    (loads && stores).ok_or_else(invalid)?;
    let (src_ptr, _, src_len) = src.raw_parts();
    let (dst_ptr, dst_cap, _) = dst.raw_parts();
    Ok((RawBuf::new(src_ptr, src_len), RawBuf::new(dst_ptr, dst_cap)))
}

/// Checked compression or decompression request on engine-owned buffers.
#[cfg(feature = "compression")]
#[derive(Debug, Clone, Copy)]
pub(crate) enum CompressionRequest {
    Compress { config: crate::compression::CompressionConfig, src: RawBuf, dst: RawBuf },
    Decompress { config: crate::compression::DecompressionConfig, src: RawBuf, dst: RawBuf },
}

// SAFETY: `CompressionRequest` holds `RawBuf` slices of in-flight buffers owned
// by the engine until its terminal event is taken (`KernelSource` permits cross-thread access).
#[cfg(feature = "compression")]
unsafe impl Send for CompressionRequest {}

#[cfg(feature = "compression")]
impl CompressionRequest {
    pub(crate) fn compress<S: KernelSource>(
        config: crate::compression::CompressionConfig,
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<Self, Error> {
        config.validate()?;
        let (src, dst) = check_src_dst(src, dst)?;
        Ok(Self::Compress { config, src, dst })
    }

    pub(crate) fn decompress<S: KernelSource>(
        config: crate::compression::DecompressionConfig,
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<Self, Error> {
        config.validate()?;
        let (src, dst) = check_src_dst(src, dst)?;
        Ok(Self::Decompress { config, src, dst })
    }

    pub(crate) const fn fits_inline(self) -> bool {
        match self {
            Self::Compress { src, .. } => src.len <= INLINE_COMPRESS_MAX,
            Self::Decompress { src, .. } => src.len <= INLINE_DECOMPRESS_MAX,
        }
    }

    pub(crate) const fn kind(self) -> crate::op::SyscallOpKind {
        match self {
            Self::Compress { .. } => crate::op::SyscallOpKind::Compress,
            Self::Decompress { .. } => crate::op::SyscallOpKind::Decompress,
        }
    }

    pub(crate) fn run(self, cookie: crate::cookie::CompletionCookie) -> crate::sys::Event {
        let res = match self {
            // SAFETY: constructors validated CPU views and engine holds both buffers.
            Self::Compress { config, src, dst } => unsafe { run_compress(config, src, dst) },
            // SAFETY: constructors validated CPU views and engine holds both buffers.
            Self::Decompress { config, src, dst } => unsafe { run_decompress(config, src, dst) },
        };
        crate::sys::Event::new(cookie, res)
    }
}

/// Checked non-cryptographic checksum request on an engine-owned buffer.
#[cfg(feature = "checksum")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChecksumRequest {
    algorithm: crate::checksum::ChecksumAlgorithm,
    buf: RawBuf,
}

// SAFETY: `ChecksumRequest` names a readable slice held by the engine until completion.
#[cfg(feature = "checksum")]
unsafe impl Send for ChecksumRequest {}

#[cfg(feature = "checksum")]
impl ChecksumRequest {
    pub(crate) fn new<S: KernelSource>(
        algorithm: crate::checksum::ChecksumAlgorithm,
        buf: &IoBuf<S, Unsubmitted>,
    ) -> Result<Self, Error> {
        let loads = matches!(buf.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        loads.ok_or(Error::new(ErrorKind::InvalidInput))?;
        let (ptr, _, len) = buf.raw_parts();
        Ok(Self { algorithm, buf: RawBuf::new(ptr, len) })
    }

    pub(crate) const fn fits_inline(self) -> bool {
        self.buf.len <= INLINE_CHECKSUM_MAX
    }

    pub(crate) const fn kind(self) -> crate::op::SyscallOpKind {
        let _ = self;
        crate::op::SyscallOpKind::Checksum
    }

    pub(crate) fn run(self, cookie: crate::cookie::CompletionCookie) -> crate::sys::Event {
        // SAFETY: `new` validated CPU read access for `self.buf` held by the engine.
        let checksum = unsafe { run_checksum(self.algorithm, self.buf) };
        let mut event = crate::sys::Event::new(cookie, Ok(self.buf.len));
        event.checksum = Some(checksum);
        event
    }
}

/// Checked crypto request borrowing the operation's `Arc` key/cipher and AAD
/// for `submit`, convertible into a `'static` [`CpuCrypto`] job when offloaded
/// to `CpuBound` or `BlockingPool`.
#[cfg(feature = "crypto")]
#[derive(Debug, Clone, Copy)]
pub(crate) enum CryptoRequest<'a> {
    AeadSeal {
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: crate::crypto::AeadNonce,
        aad: &'a [u8],
        src: RawBuf,
        dst: RawBuf,
    },
    AeadOpen {
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: crate::crypto::AeadNonce,
        aad: &'a [u8],
        src: RawBuf,
        dst: RawBuf,
    },
    Hash {
        algorithm: crate::crypto::HashAlgorithm,
        buf: RawBuf,
    },
    Mac {
        key: &'a alloc::sync::Arc<crate::crypto::MacKey>,
        buf: RawBuf,
        dst: RawBuf,
    },
    Kdf {
        key: &'a alloc::sync::Arc<crate::crypto::KdfKey>,
        params: &'a crate::crypto::KdfParams,
        dst: RawBuf,
    },
    Sign {
        key: &'a alloc::sync::Arc<crate::crypto::SigningKey>,
        src: RawBuf,
        dst: RawBuf,
    },
    Verify {
        key: &'a alloc::sync::Arc<crate::crypto::VerifyingKey>,
        message: RawBuf,
        signature: RawBuf,
    },
    KeyExchange {
        secret: &'a alloc::sync::Arc<crate::crypto::KeyExchangeSecret>,
        peer: RawBuf,
        dst: RawBuf,
    },
    AsymmetricSeal {
        recipient: &'a alloc::sync::Arc<crate::crypto::HpkePublicKey>,
        info: &'a [u8],
        aad: &'a [u8],
        src: RawBuf,
        dst: RawBuf,
    },
    AsymmetricOpen {
        recipient: &'a alloc::sync::Arc<crate::crypto::HpkePrivateKey>,
        info: &'a [u8],
        aad: &'a [u8],
        src: RawBuf,
        dst: RawBuf,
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
        nonce: crate::crypto::AeadNonce,
        aad: crate::crypto::AeadAad,
        src: RawBuf,
        dst: RawBuf,
    },
    AeadOpen {
        key: alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: crate::crypto::AeadNonce,
        aad: crate::crypto::AeadAad,
        src: RawBuf,
        dst: RawBuf,
    },
    Hash {
        algorithm: crate::crypto::HashAlgorithm,
        buf: RawBuf,
    },
    Mac {
        key: alloc::sync::Arc<crate::crypto::MacKey>,
        buf: RawBuf,
        dst: RawBuf,
    },
    Kdf {
        key: alloc::sync::Arc<crate::crypto::KdfKey>,
        params: crate::crypto::KdfParams,
        dst: RawBuf,
    },
    Sign {
        key: alloc::sync::Arc<crate::crypto::SigningKey>,
        src: RawBuf,
        dst: RawBuf,
    },
    Verify {
        key: alloc::sync::Arc<crate::crypto::VerifyingKey>,
        message: RawBuf,
        signature: RawBuf,
    },
    KeyExchange {
        secret: alloc::sync::Arc<crate::crypto::KeyExchangeSecret>,
        peer: RawBuf,
        dst: RawBuf,
    },
    AsymmetricSeal {
        recipient: alloc::sync::Arc<crate::crypto::HpkePublicKey>,
        info: crate::crypto::HpkeInfo,
        aad: crate::crypto::AeadAad,
        src: RawBuf,
        dst: RawBuf,
    },
    AsymmetricOpen {
        recipient: alloc::sync::Arc<crate::crypto::HpkePrivateKey>,
        info: crate::crypto::HpkeInfo,
        aad: crate::crypto::AeadAad,
        src: RawBuf,
        dst: RawBuf,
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
// alongside `Send + Sync` `Arc<...>` key handles.
#[cfg(feature = "crypto")]
unsafe impl Send for CpuCrypto {}

#[cfg(feature = "crypto")]
impl CryptoRequest<'_> {
    /// Validates `src` and `dst` CPU views and lengths for `AeadSeal`.
    pub(crate) fn aead_seal<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: crate::crypto::AeadNonce,
        aad: &'a [u8],
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        (nonce.len() == key.algorithm().nonce_len()).ok_or_else(invalid)?;
        let (src_raw, dst_raw) = check_src_dst(src, dst)?;
        let src_len = usize_from(src_raw.len);
        let dst_cap = usize_from(dst_raw.len);
        (src_len <= crate::crypto::AEAD_MAX_PLAINTEXT_LEN).ok_or_else(invalid)?;
        let needed = src_len.checked_add(crate::crypto::AEAD_TAG_LEN).ok_or_else(invalid)?;
        (dst_cap >= needed).ok_or_else(invalid)?;
        Ok(CryptoRequest::AeadSeal {
            key,
            nonce,
            aad,
            src: src_raw,
            dst: dst_raw
                .subrange(0, u32::try_from(needed).map_err(|_| invalid())?)
                .ok_or_else(invalid)?,
        })
    }

    /// Validates `src` and `dst` CPU views and lengths for `AeadOpen`.
    pub(crate) fn aead_open<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::AeadKey>,
        nonce: crate::crypto::AeadNonce,
        aad: &'a [u8],
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        (nonce.len() == key.algorithm().nonce_len()).ok_or_else(invalid)?;
        let (src_raw, dst_raw) = check_src_dst(src, dst)?;
        let src_len = usize_from(src_raw.len);
        let dst_cap = usize_from(dst_raw.len);
        let pt_len = src_len.checked_sub(crate::crypto::AEAD_TAG_LEN).ok_or_else(invalid)?;
        (pt_len <= crate::crypto::AEAD_MAX_PLAINTEXT_LEN && dst_cap >= pt_len)
            .ok_or_else(invalid)?;
        Ok(CryptoRequest::AeadOpen {
            key,
            nonce,
            aad,
            src: src_raw,
            dst: dst_raw
                .subrange(0, u32::try_from(pt_len).map_err(|_| invalid())?)
                .ok_or_else(invalid)?,
        })
    }

    /// Validates `buf` CPU read view and algorithm bounds for `Hash`.
    pub(crate) fn hash<S: KernelSource>(
        algorithm: crate::crypto::HashAlgorithm,
        buf: &IoBuf<S, Unsubmitted>,
    ) -> Result<Self, Error> {
        algorithm.validate_digest()?;
        let loads = matches!(buf.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        loads.ok_or(Error::new(ErrorKind::InvalidInput))?;
        let (ptr, _, len) = buf.raw_parts();
        Ok(Self::Hash { algorithm, buf: RawBuf::new(ptr, len) })
    }

    /// Validates `buf` and `dst` for `Mac`.
    pub(crate) fn mac<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::MacKey>,
        buf: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let (buf_raw, dst_raw) = check_src_dst(buf, dst)?;
        let tag_len = key.algorithm().tag_len();
        (usize_from(dst_raw.len) >= tag_len).ok_or_else(invalid)?;
        let tag_u32 = u32::try_from(tag_len).map_err(|_| invalid())?;
        Ok(CryptoRequest::Mac {
            key,
            buf: buf_raw,
            dst: dst_raw.subrange(0, tag_u32).ok_or_else(invalid)?,
        })
    }

    /// Validates `params` and `dst` for `Kdf`.
    pub(crate) fn kdf<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::KdfKey>,
        params: &'a crate::crypto::KdfParams,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        params.validate_for(key.algorithm())?;
        let stores = matches!(dst.cpu_view(), CpuView::ReadWrite);
        stores.ok_or_else(invalid)?;
        let (dst_ptr, dst_cap, _) = dst.raw_parts();
        let needed = params.output_len();
        (dst_cap >= needed).ok_or_else(invalid)?;
        Ok(CryptoRequest::Kdf { key, params, dst: RawBuf::new(dst_ptr, needed) })
    }

    /// Validates `src` and `dst` for `Sign`.
    pub(crate) fn sign<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::SigningKey>,
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let (src_raw, dst_raw) = check_src_dst(src, dst)?;
        (usize_from(dst_raw.len) >= key.max_signature_len())
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        Ok(CryptoRequest::Sign { key, src: src_raw, dst: dst_raw })
    }

    /// Validates `message` and `signature` for `Verify`.
    pub(crate) fn verify<'a, S: KernelSource>(
        key: &'a alloc::sync::Arc<crate::crypto::VerifyingKey>,
        message: &IoBuf<S, Unsubmitted>,
        signature: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let msg_ok = matches!(message.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        let sig_ok = matches!(signature.cpu_view(), CpuView::Read | CpuView::ReadWrite);
        (msg_ok && sig_ok).ok_or_else(invalid)?;
        let (msg_ptr, _, msg_len) = message.raw_parts();
        let (sig_ptr, _, sig_len) = signature.raw_parts();
        (sig_len <= crate::crypto::SIGNATURE_MAX_LEN).ok_or_else(invalid)?;
        Ok(CryptoRequest::Verify {
            key,
            message: RawBuf::new(msg_ptr, msg_len),
            signature: RawBuf::new(sig_ptr, sig_len),
        })
    }

    /// Validates `peer` and `dst` for `KeyExchange`.
    pub(crate) fn key_exchange<'a, S: KernelSource>(
        secret: &'a alloc::sync::Arc<crate::crypto::KeyExchangeSecret>,
        peer: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let (peer_raw, dst_raw) = check_src_dst(peer, dst)?;
        let peer_len = usize_from(peer_raw.len);
        (peer_len == secret.algorithm().peer_input_len()
            && peer_len <= crate::crypto::KEY_EXCHANGE_MAX_INPUT_LEN)
            .ok_or_else(invalid)?;
        let ss_len = secret.algorithm().shared_secret_len();
        (usize_from(dst_raw.len) >= ss_len).ok_or_else(invalid)?;
        let ss_u32 = u32::try_from(ss_len).map_err(|_| invalid())?;
        Ok(CryptoRequest::KeyExchange {
            secret,
            peer: peer_raw,
            dst: dst_raw.subrange(0, ss_u32).ok_or_else(invalid)?,
        })
    }

    /// Validates `src` and `dst` for `AsymmetricSeal` (HPKE).
    pub(crate) fn asymmetric_seal<'a, S: KernelSource>(
        recipient: &'a alloc::sync::Arc<crate::crypto::HpkePublicKey>,
        info: &'a [u8],
        aad: &'a [u8],
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let (src_raw, dst_raw) = check_src_dst(src, dst)?;
        let src_len = usize_from(src_raw.len);
        (src_len <= crate::crypto::AEAD_MAX_PLAINTEXT_LEN).ok_or_else(invalid)?;
        let needed = src_len.checked_add(recipient.suite().wire_overhead()).ok_or_else(invalid)?;
        (usize_from(dst_raw.len) >= needed).ok_or_else(invalid)?;
        let needed_u32 = u32::try_from(needed).map_err(|_| invalid())?;
        Ok(CryptoRequest::AsymmetricSeal {
            recipient,
            info,
            aad,
            src: src_raw,
            dst: dst_raw.subrange(0, needed_u32).ok_or_else(invalid)?,
        })
    }

    /// Validates `src` and `dst` for `AsymmetricOpen` (HPKE).
    pub(crate) fn asymmetric_open<'a, S: KernelSource>(
        recipient: &'a alloc::sync::Arc<crate::crypto::HpkePrivateKey>,
        info: &'a [u8],
        aad: &'a [u8],
        src: &IoBuf<S, Unsubmitted>,
        dst: &IoBuf<S, Unsubmitted>,
    ) -> Result<CryptoRequest<'a>, Error> {
        let invalid = || Error::new(ErrorKind::InvalidInput);
        let (src_raw, dst_raw) = check_src_dst(src, dst)?;
        let src_len = usize_from(src_raw.len);
        let pt_len = src_len.checked_sub(recipient.suite().wire_overhead()).ok_or_else(invalid)?;
        (pt_len <= crate::crypto::AEAD_MAX_PLAINTEXT_LEN && usize_from(dst_raw.len) >= pt_len)
            .ok_or_else(invalid)?;
        let pt_u32 = u32::try_from(pt_len).map_err(|_| invalid())?;
        Ok(CryptoRequest::AsymmetricOpen {
            recipient,
            info,
            aad,
            src: src_raw,
            dst: dst_raw.subrange(0, pt_u32).ok_or_else(invalid)?,
        })
    }

    /// Whether this operation stays on `Inline` (`true`) or offloads to
    /// `CpuBound` / `BlockingPool` (`false`). Heavy asymmetric operations always
    /// offload.
    pub(crate) const fn fits_inline(self) -> bool {
        match self {
            Self::AeadSeal { src, .. }
            | Self::AeadOpen { src, .. }
            | Self::TlsSealRecord { src, .. } => src.len <= INLINE_AEAD_MAX,
            Self::TlsOpenRecord { wire, .. } => wire.len <= INLINE_AEAD_MAX,
            Self::Hash { buf, .. } => buf.len <= INLINE_HASH_MAX,
            Self::Mac { buf, .. } => buf.len <= INLINE_MAC_MAX,
            Self::Kdf { dst, .. } => dst.len <= INLINE_KDF_MAX,
            Self::Sign { .. }
            | Self::Verify { .. }
            | Self::KeyExchange { .. }
            | Self::AsymmetricSeal { .. }
            | Self::AsymmetricOpen { .. } => false,
        }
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
            Self::Mac { .. } => crate::op::SyscallOpKind::Mac,
            Self::Kdf { .. } => crate::op::SyscallOpKind::Kdf,
            Self::Sign { .. } => crate::op::SyscallOpKind::Sign,
            Self::Verify { .. } => crate::op::SyscallOpKind::Verify,
            Self::KeyExchange { .. } => crate::op::SyscallOpKind::KeyExchange,
            Self::AsymmetricSeal { .. } => crate::op::SyscallOpKind::AsymmetricSeal,
            Self::AsymmetricOpen { .. } => crate::op::SyscallOpKind::AsymmetricOpen,
        }
    }

    /// Executes the crypto operation synchronously and builds its terminal `Event`.
    pub(crate) fn run(self, cookie: crate::cookie::CompletionCookie) -> crate::sys::Event {
        match self {
            Self::AeadSeal { key, nonce, aad, src, dst } => {
                // SAFETY: `aead_seal` validated CPU read access for `src`,
                // exclusive CPU write access for `dst`, and distinct engine-owned buffers.
                let res = unsafe { run_aead_seal(key, nonce.as_bytes(), aad, src, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::AeadOpen { key, nonce, aad, src, dst } => {
                // SAFETY: `aead_open` validated CPU read access for `src`,
                // exclusive CPU write access for `dst`, and distinct engine-owned buffers.
                let res = unsafe { run_aead_open(key, nonce.as_bytes(), aad, src, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::Hash { algorithm, buf } => {
                // SAFETY: `hash` validated CPU read access for `buf` held by the engine.
                let digest = unsafe { run_hash(algorithm, buf) };
                let mut event = crate::sys::Event::new(cookie, Ok(buf.len));
                event.digest = Some(digest);
                event
            }
            Self::Mac { key, buf, dst } => {
                // SAFETY: `mac` validated readable `buf` and exclusive writable `dst`.
                let res = unsafe { run_mac(key, buf, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::Kdf { key, params, dst } => {
                // SAFETY: `kdf` validated exclusive writable `dst`.
                let res = unsafe { run_kdf(key, params, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::Sign { key, src, dst } => {
                // SAFETY: `sign` validated readable `src` and exclusive writable `dst`.
                let res = unsafe { run_sign(key, src, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::Verify { key, message, signature } => {
                // SAFETY: `verify` validated readable `message` and `signature`.
                let res = unsafe { run_verify(key, message, signature) };
                crate::sys::Event::new(cookie, res)
            }
            Self::KeyExchange { secret, peer, dst } => {
                // SAFETY: `key_exchange` validated readable `peer` and exclusive writable `dst`.
                let res = unsafe { run_key_exchange(secret, peer, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::AsymmetricSeal { recipient, info, aad, src, dst } => {
                // SAFETY: `asymmetric_seal` validated readable `src` and exclusive writable `dst`.
                let res = unsafe { run_hpke_seal(recipient, info, aad, src, dst) };
                crate::sys::Event::new(cookie, res)
            }
            Self::AsymmetricOpen { recipient, info, aad, src, dst } => {
                // SAFETY: `asymmetric_open` validated readable `src` and exclusive writable `dst`.
                let res = unsafe { run_hpke_open(recipient, info, aad, src, dst) };
                crate::sys::Event::new(cookie, res)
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

    /// Clones `Arc` handles and copies inline AAD/info/params into a `'static` [`CpuCrypto`].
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
            Self::Mac { key, buf, dst } => {
                CpuCrypto::Mac { key: alloc::sync::Arc::clone(key), buf, dst }
            }
            Self::Kdf { key, params, dst } => {
                CpuCrypto::Kdf { key: alloc::sync::Arc::clone(key), params: params.clone(), dst }
            }
            Self::Sign { key, src, dst } => {
                CpuCrypto::Sign { key: alloc::sync::Arc::clone(key), src, dst }
            }
            Self::Verify { key, message, signature } => {
                CpuCrypto::Verify { key: alloc::sync::Arc::clone(key), message, signature }
            }
            Self::KeyExchange { secret, peer, dst } => {
                CpuCrypto::KeyExchange { secret: alloc::sync::Arc::clone(secret), peer, dst }
            }
            Self::AsymmetricSeal { recipient, info, aad, src, dst } => CpuCrypto::AsymmetricSeal {
                recipient: alloc::sync::Arc::clone(recipient),
                info: crate::crypto::HpkeInfo::from_slice(info)?,
                aad: crate::crypto::AeadAad::from_slice(aad)?,
                src,
                dst,
            },
            Self::AsymmetricOpen { recipient, info, aad, src, dst } => CpuCrypto::AsymmetricOpen {
                recipient: alloc::sync::Arc::clone(recipient),
                info: crate::crypto::HpkeInfo::from_slice(info)?,
                aad: crate::crypto::AeadAad::from_slice(aad)?,
                src,
                dst,
            },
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
            Self::Mac { key, buf, dst } => CryptoRequest::Mac { key, buf: *buf, dst: *dst },
            Self::Kdf { key, params, dst } => CryptoRequest::Kdf { key, params, dst: *dst },
            Self::Sign { key, src, dst } => CryptoRequest::Sign { key, src: *src, dst: *dst },
            Self::Verify { key, message, signature } => {
                CryptoRequest::Verify { key, message: *message, signature: *signature }
            }
            Self::KeyExchange { secret, peer, dst } => {
                CryptoRequest::KeyExchange { secret, peer: *peer, dst: *dst }
            }
            Self::AsymmetricSeal { recipient, info, aad, src, dst } => {
                CryptoRequest::AsymmetricSeal {
                    recipient,
                    info: info.as_bytes(),
                    aad: aad.as_bytes(),
                    src: *src,
                    dst: *dst,
                }
            }
            Self::AsymmetricOpen { recipient, info, aad, src, dst } => {
                CryptoRequest::AsymmetricOpen {
                    recipient,
                    info: info.as_bytes(),
                    aad: aad.as_bytes(),
                    src: *src,
                    dst: *dst,
                }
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
/// `src` is valid for CPU reads of `src.len` initialised bytes and `dst` is
/// exclusively writable for `dst.len` bytes.
#[cfg(feature = "compression")]
unsafe fn run_compress(
    config: crate::compression::CompressionConfig,
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `src` is readable and initialised for `src.len` bytes.
    let input = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable for `dst.len` bytes.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::compression::compress_uninit(config, input, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `src` is valid for CPU reads of `src.len` initialised bytes and `dst` is
/// exclusively writable for `dst.len` bytes.
#[cfg(feature = "compression")]
unsafe fn run_decompress(
    config: crate::compression::DecompressionConfig,
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `src` is readable and initialised for `src.len` bytes.
    let input = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable for `dst.len` bytes.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::compression::decompress_uninit(config, input, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `buf` is valid for CPU reads of `buf.len` initialised bytes.
#[cfg(feature = "checksum")]
unsafe fn run_checksum(
    algorithm: crate::checksum::ChecksumAlgorithm,
    buf: RawBuf,
) -> crate::checksum::Checksum {
    // SAFETY: caller guarantees `buf` is readable and initialised for `buf.len` bytes.
    let data = unsafe { core::slice::from_raw_parts(buf.ptr.as_ptr(), usize_from(buf.len)) };
    crate::checksum::checksum(algorithm, data)
}

/// # Safety
/// `src` is valid for CPU reads of `src.len` initialised bytes, `dst` is
/// exclusively writable for `dst.len` (possibly uninitialised) bytes, and the
/// two ranges are disjoint.
#[cfg(feature = "crypto")]
unsafe fn run_aead_seal(
    key: &crate::crypto::AeadKey,
    nonce: &[u8],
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
    nonce: &[u8],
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
/// `buf` is valid for CPU reads of `buf.len` initialised bytes, `dst` is
/// exclusively writable for `dst.len` bytes.
#[cfg(feature = "crypto")]
unsafe fn run_mac(key: &crate::crypto::MacKey, buf: RawBuf, dst: RawBuf) -> Result<u32, Error> {
    // SAFETY: caller guarantees `buf` is readable and initialised.
    let data = unsafe { core::slice::from_raw_parts(buf.ptr.as_ptr(), usize_from(buf.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable for `dst.len` bytes.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::mac_uninit(key, data, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `dst` is exclusively writable for `dst.len` bytes.
#[cfg(feature = "crypto")]
unsafe fn run_kdf(
    key: &crate::crypto::KdfKey,
    params: &crate::crypto::KdfParams,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `dst` is exclusively writable for `dst.len` bytes.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::kdf_derive_uninit(key, params, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `src` is valid for CPU reads of `src.len` bytes and `dst` is exclusively
/// writable for `dst.len` bytes.
#[cfg(feature = "crypto")]
unsafe fn run_sign(
    key: &crate::crypto::SigningKey,
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `src` is readable and initialised.
    let msg = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::sign_uninit(key, msg, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `message` and `signature` are valid for CPU reads for their lengths.
#[cfg(feature = "crypto")]
unsafe fn run_verify(
    key: &crate::crypto::VerifyingKey,
    message: RawBuf,
    signature: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `message` is readable and initialised.
    let msg = unsafe { core::slice::from_raw_parts(message.ptr.as_ptr(), usize_from(message.len)) };
    // SAFETY: caller guarantees `signature` is readable and initialised.
    let sig =
        unsafe { core::slice::from_raw_parts(signature.ptr.as_ptr(), usize_from(signature.len)) };
    crate::crypto::verify(key, msg, sig)?;
    Ok(0)
}

/// # Safety
/// `peer` is valid for CPU reads and `dst` is exclusively writable.
#[cfg(feature = "crypto")]
unsafe fn run_key_exchange(
    secret: &crate::crypto::KeyExchangeSecret,
    peer: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `peer` is readable and initialised.
    let peer_bytes =
        unsafe { core::slice::from_raw_parts(peer.ptr.as_ptr(), usize_from(peer.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::key_exchange_uninit(secret, peer_bytes, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `src` is valid for CPU reads and `dst` is exclusively writable.
#[cfg(feature = "crypto")]
unsafe fn run_hpke_seal(
    recipient: &crate::crypto::HpkePublicKey,
    info: &[u8],
    aad: &[u8],
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `src` is readable and initialised.
    let pt = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::hpke_seal_uninit(recipient, info, aad, pt, out)?;
    u32::try_from(written).map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// # Safety
/// `src` is valid for CPU reads and `dst` is exclusively writable.
#[cfg(feature = "crypto")]
unsafe fn run_hpke_open(
    recipient: &crate::crypto::HpkePrivateKey,
    info: &[u8],
    aad: &[u8],
    src: RawBuf,
    dst: RawBuf,
) -> Result<u32, Error> {
    // SAFETY: caller guarantees `src` is readable and initialised.
    let sealed = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    // SAFETY: caller guarantees `dst` is exclusively writable.
    let out = unsafe {
        core::slice::from_raw_parts_mut(
            dst.ptr.as_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            usize_from(dst.len),
        )
    };
    let written = crate::crypto::hpke_open_uninit(recipient, info, aad, sealed, out)?;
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

/// Borrows one or two graph handoff transforms (`GraphOp::Transform` or
/// `PlannedOp::FusedTransform`) across engine-owned handoff buffers,
/// convertible into `'static` [`CpuTransform`] when offloaded.
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct TransformRequest<'a> {
    first: &'a crate::graph::HandoffTransform,
    second: Option<&'a crate::graph::HandoffTransform>,
    src: RawBuf,
    dst: Option<RawBuf>,
}

/// Owned `'static` graph handoff transform job for `CpuBound` and `BlockingPool`.
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[derive(Debug, Clone)]
pub(crate) struct CpuTransform {
    first: crate::graph::HandoffTransform,
    second: Option<crate::graph::HandoffTransform>,
    src: RawBuf,
    dst: Option<RawBuf>,
}

// SAFETY: `src` and `dst` are disjoint `GraphMemory::Heap` handoff buffers held
// by the engine until completion, alongside `Send + Sync` transform parameters.
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
unsafe impl Send for CpuTransform {}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
impl<'a> TransformRequest<'a> {
    pub(crate) const fn single(
        op: &'a crate::graph::HandoffTransform,
        src: RawBuf,
        dst: Option<RawBuf>,
    ) -> Self {
        Self { first: op, second: None, src, dst }
    }

    pub(crate) const fn fused(
        first: &'a crate::graph::HandoffTransform,
        second: &'a crate::graph::HandoffTransform,
        src: RawBuf,
        dst: Option<RawBuf>,
    ) -> Self {
        Self { first, second: Some(second), src, dst }
    }

    pub(crate) const fn kind(self) -> crate::op::SyscallOpKind {
        match self.second {
            Some(second) => second.kind(),
            None => self.first.kind(),
        }
    }

    pub(crate) const fn fits_inline(self) -> bool {
        if self.second.is_some() {
            return false;
        }
        transform_fits_inline(self.first, self.src.len)
    }

    pub(crate) fn run(self, cookie: crate::cookie::CompletionCookie) -> crate::sys::Event {
        // SAFETY: `src` and `dst` are distinct engine-owned handoff buffers
        // readable/writable for their lengths until this completion is reaped.
        unsafe { run_transform_chain(self.first, self.second, self.src, self.dst, cookie) }
    }

    pub(crate) fn into_owned(self) -> CpuTransform {
        CpuTransform {
            first: self.first.clone(),
            second: self.second.cloned(),
            src: self.src,
            dst: self.dst,
        }
    }
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
impl CpuTransform {
    pub(crate) fn run(&self, cookie: crate::cookie::CompletionCookie) -> crate::sys::Event {
        let req = TransformRequest {
            first: &self.first,
            second: self.second.as_ref(),
            src: self.src,
            dst: self.dst,
        };
        req.run(cookie)
    }
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
const fn transform_fits_inline(op: &crate::graph::HandoffTransform, len: u32) -> bool {
    use crate::graph::HandoffTransform as H;
    match op {
        #[cfg(feature = "compression")]
        H::Compress(_) => len <= INLINE_COMPRESS_MAX,
        #[cfg(feature = "compression")]
        H::Decompress(_) => len <= INLINE_DECOMPRESS_MAX,
        #[cfg(feature = "checksum")]
        H::Checksum(_) => len <= INLINE_CHECKSUM_MAX,
        #[cfg(feature = "crypto")]
        H::Hash(_) => len <= INLINE_HASH_MAX,
        #[cfg(feature = "crypto")]
        H::Mac(_) => len <= INLINE_MAC_MAX,
        #[cfg(feature = "crypto")]
        H::AeadSeal { .. } | H::AeadOpen { .. } => len <= INLINE_AEAD_MAX,
        #[cfg(feature = "crypto")]
        H::Sign(_) | H::AsymmetricSeal { .. } | H::AsymmetricOpen { .. } => false,
    }
}

/// # Safety
/// `src` is valid for CPU reads of `src.len` initialised bytes, and `dst` (if
/// `Some`) is exclusively writable for `dst.len` bytes and disjoint from `src`.
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
unsafe fn run_transform_chain(
    first: &crate::graph::HandoffTransform,
    second: Option<&crate::graph::HandoffTransform>,
    src: RawBuf,
    dst: Option<RawBuf>,
    cookie: crate::cookie::CompletionCookie,
) -> crate::sys::Event {
    // SAFETY: caller guarantees `src` is readable and initialised for `src.len` bytes.
    let src_bytes = unsafe { core::slice::from_raw_parts(src.ptr.as_ptr(), usize_from(src.len)) };
    match second {
        None => {
            // SAFETY: caller guarantees `dst` (if `Some`) is exclusively writable and disjoint from `src`.
            unsafe { exec_single_transform(first, src_bytes, dst, cookie) }
        }
        Some(second_op) if !second_op.outputs_buffer() => {
            // First produces into `dst`, second observes `dst[..written]`.
            let Some(dst_raw) = dst else {
                return crate::sys::Event::new(cookie, Err(Error::new(ErrorKind::InvalidInput)));
            };
            // SAFETY: caller guarantees `dst_raw` is exclusively writable and disjoint from `src`.
            let dst_mut = unsafe {
                core::slice::from_raw_parts_mut(dst_raw.ptr.as_ptr(), usize_from(dst_raw.len))
            };
            let written = match exec_transform_to_slice(first, src_bytes, dst_mut) {
                Ok(n) => n,
                Err(err) => return crate::sys::Event::new(cookie, Err(err)),
            };
            let Some(mid) = dst_mut.get(..written) else {
                return crate::sys::Event::new(cookie, Err(Error::new(ErrorKind::InvalidInput)));
            };
            // SAFETY: `mid` is initialised by `exec_transform_to_slice`.
            let mut event = unsafe { exec_single_transform(second_op, mid, None, cookie) };
            if event.result.is_ok()
                && let Ok(n_u32) = u32::try_from(written)
            {
                event.result = Ok(n_u32);
            }
            event
        }
        Some(second_op) => {
            // Both produce buffers: run `first` into a fallibly allocated scratch Vec,
            // then `second` into `dst`.
            let cap = dst.map_or(64 * 1024, |d| usize_from(d.len).max(4096));
            let mut scratch = match crate::fallible::vec::<u8>(cap) {
                Ok(mut v) => {
                    v.resize(cap, 0);
                    v
                }
                Err(err) => return crate::sys::Event::new(cookie, Err(err)),
            };
            let mid_len = match exec_transform_to_slice(first, src_bytes, &mut scratch) {
                Ok(n) => n,
                Err(err) => return crate::sys::Event::new(cookie, Err(err)),
            };
            let Some(mid) = scratch.get(..mid_len) else {
                return crate::sys::Event::new(cookie, Err(Error::new(ErrorKind::InvalidInput)));
            };
            // SAFETY: `dst` (if `Some`) is exclusively writable and disjoint from `scratch`.
            unsafe { exec_single_transform(second_op, mid, dst, cookie) }
        }
    }
}

/// # Safety
/// `dst` (when `Some`) is exclusively writable for `dst.len` bytes.
#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
unsafe fn exec_single_transform(
    op: &crate::graph::HandoffTransform,
    src_bytes: &[u8],
    #[cfg_attr(not(any(feature = "compression", feature = "crypto")), allow(unused_variables))]
    dst: Option<RawBuf>,
    cookie: crate::cookie::CompletionCookie,
) -> crate::sys::Event {
    match op {
        #[cfg(feature = "checksum")]
        crate::graph::HandoffTransform::Checksum(algorithm) => {
            let csum = crate::checksum::checksum(*algorithm, src_bytes);
            let mut event = crate::sys::Event::new(
                cookie,
                Ok(u32::try_from(src_bytes.len()).unwrap_or(u32::MAX)),
            );
            event.checksum = Some(csum);
            event
        }
        #[cfg(feature = "crypto")]
        crate::graph::HandoffTransform::Hash(algorithm) => {
            match crate::crypto::try_hash(*algorithm, src_bytes) {
                Ok(digest) => {
                    let mut event = crate::sys::Event::new(
                        cookie,
                        Ok(u32::try_from(src_bytes.len()).unwrap_or(u32::MAX)),
                    );
                    event.digest = Some(digest);
                    event
                }
                Err(err) => crate::sys::Event::new(cookie, Err(err)),
            }
        }
        #[cfg(any(feature = "compression", feature = "crypto"))]
        other => {
            let Some(dst_raw) = dst else {
                return crate::sys::Event::new(cookie, Err(Error::new(ErrorKind::InvalidInput)));
            };
            // SAFETY: caller guarantees `dst_raw` is exclusively writable for `dst_raw.len` bytes.
            let dst_mut = unsafe {
                core::slice::from_raw_parts_mut(dst_raw.ptr.as_ptr(), usize_from(dst_raw.len))
            };
            let res = exec_transform_to_slice(other, src_bytes, dst_mut)
                .and_then(|n| u32::try_from(n).map_err(|_| Error::new(ErrorKind::InvalidInput)));
            crate::sys::Event::new(cookie, res)
        }
    }
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[cfg_attr(
    not(any(feature = "compression", feature = "crypto")),
    allow(unused_variables, clippy::missing_const_for_fn)
)]
fn exec_transform_to_slice(
    op: &crate::graph::HandoffTransform,
    src: &[u8],
    dst: &mut [u8],
) -> Result<usize, Error> {
    use crate::graph::HandoffTransform as H;
    match op {
        #[cfg(feature = "compression")]
        H::Compress(config) => crate::compression::compress(*config, src, dst),
        #[cfg(feature = "compression")]
        H::Decompress(config) => crate::compression::decompress(*config, src, dst),
        #[cfg(feature = "checksum")]
        H::Checksum(_) => Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(feature = "crypto")]
        H::Hash(_) => Err(Error::new(ErrorKind::InvalidInput)),
        #[cfg(feature = "crypto")]
        H::Mac(key) => crate::crypto::mac_into(key, src, dst),
        #[cfg(feature = "crypto")]
        H::Sign(key) => crate::crypto::sign(key, src, dst),
        #[cfg(feature = "crypto")]
        H::AeadSeal { key, nonce, aad } => {
            crate::crypto::aead_seal(key, nonce.as_bytes(), aad.as_bytes(), src, dst)
        }
        #[cfg(feature = "crypto")]
        H::AeadOpen { key, nonce, aad } => {
            crate::crypto::aead_open(key, nonce.as_bytes(), aad.as_bytes(), src, dst)
        }
        #[cfg(feature = "crypto")]
        H::AsymmetricSeal { recipient, info, aad } => {
            crate::crypto::hpke_seal(recipient, info.as_bytes(), aad.as_bytes(), src, dst)
        }
        #[cfg(feature = "crypto")]
        H::AsymmetricOpen { recipient, info, aad } => {
            crate::crypto::hpke_open(recipient, info.as_bytes(), aad.as_bytes(), src, dst)
        }
    }
}

#[cfg(feature = "rayon")]
pub(crate) use parallel::{Closures, CpuPool, CpuSpawner, start_pool};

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
    use portable_atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use std::panic::catch_unwind;

    use crossbeam_channel::{Receiver, Sender};

    use super::{INLINE_COPY_MAX, MemCopy, halves};
    use crate::backend::Backend;
    use crate::cookie::CompletionCookie;
    use crate::coverage::{self, Os};
    use crate::engine::RemoteShared;
    use crate::error::{Error, ErrorKind};
    use crate::num::usize_from;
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
        closures: Option<Closures<'scope>>,
        /// How far each slot's closure has come, for one that is an operation.
        states: &'scope [AtomicU8],
    }

    /// The caller's closures on rayon's threads, counted for every engine
    /// on one `ProcessControlBlock`.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Closures<'scope> {
        unfinished: &'scope AtomicUsize,
        most: usize,
    }

    impl<'scope> Closures<'scope> {
        /// All of the global pool's threads but one. `None` on a rayon
        /// thread: the engine blocks it while it waits, so that the free
        /// one could be the engine's own.
        pub(crate) fn new(unfinished: &'scope AtomicUsize) -> Option<Self> {
            if rayon::current_thread_index().is_some() {
                return None;
            }
            Some(Self { unfinished, most: rayon::current_num_threads().saturating_sub(1) })
        }

        #[cfg(test)]
        pub(crate) const fn with_most(unfinished: &'scope AtomicUsize, most: usize) -> Self {
            Self { unfinished, most }
        }

        /// Only the count itself is shared, so relaxed is enough.
        fn claim(self) -> bool {
            self.unfinished
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |unfinished| {
                    (unfinished < self.most).then(|| unfinished.saturating_add(1))
                })
                .is_ok()
        }

        /// Reports the end of a closure that is an operation.
        fn report(self, event: Event, done: &Sender<Event>, remote: &RemoteShared) {
            // Before the event, so that the engine finds its place free.
            self.unfinished.fetch_sub(1, Ordering::Relaxed);
            if done.send(event).is_ok() {
                remote.notify();
            }
        }

        fn run(self, closure: crate::offload::Closure) {
            let ended = closure.run();
            // Before the end, so that the scope finds its place free.
            self.unfinished.fetch_sub(1, Ordering::Relaxed);
            drop(ended);
        }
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
            closures: Option<Closures<'scope>>,
            states: &'scope [AtomicU8],
        ) -> Self {
            Self { scope, done, remote, closures, states }
        }
    }

    pub(crate) trait CpuScope: core::fmt::Debug {
        /// `None` if rayon takes no closures.
        fn closures(&self) -> Option<Closures<'_>>;
        fn spawn_closure(&self, closure: crate::offload::Closure);
        /// `false` if rayon takes no closures, and the closure is gone.
        fn spawn_offload(&self, closure: crate::offload::Erased, cookie: CompletionCookie) -> bool;
        /// Withdraws an offloaded closure that has not started.
        fn withdraw(&self, cookie: CompletionCookie);
        fn spawn_copy(&self, copy: MemCopy, cookie: CompletionCookie);
        #[cfg(feature = "compression")]
        fn spawn_compression(&self, job: super::CompressionRequest, cookie: CompletionCookie);
        #[cfg(feature = "checksum")]
        fn spawn_checksum(&self, job: super::ChecksumRequest, cookie: CompletionCookie);
        #[cfg(feature = "crypto")]
        fn spawn_crypto(&self, job: super::CpuCrypto, cookie: CompletionCookie);
        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        fn spawn_transform(&self, job: super::CpuTransform, cookie: CompletionCookie);
    }

    impl CpuScope for CpuSpawner<'_, '_> {
        fn closures(&self) -> Option<Closures<'_>> {
            self.closures
        }

        fn spawn_closure(&self, closure: crate::offload::Closure) {
            if let Some(closures) = self.closures {
                self.scope.spawn(move |_| closures.run(closure));
            }
        }

        fn spawn_offload(&self, closure: crate::offload::Erased, cookie: CompletionCookie) -> bool {
            let state = self.states.get(usize_from(cookie.slot().value()));
            let (Some(closures), Some(state)) = (self.closures, state) else { return false };
            crate::pool::queue_job(state);
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| {
                let event = closure.run_operation(cookie, Some(state));
                closures.report(event, done, remote);
            });
            true
        }

        fn withdraw(&self, cookie: CompletionCookie) {
            if let Some(state) = self.states.get(usize_from(cookie.slot().value())) {
                crate::pool::withdraw_job(state);
            }
        }

        fn spawn_copy(&self, copy: MemCopy, cookie: CompletionCookie) {
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| copy_and_post(copy, cookie, done, remote));
        }

        #[cfg(feature = "compression")]
        fn spawn_compression(&self, job: super::CompressionRequest, cookie: CompletionCookie) {
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| compression_and_post(job, cookie, done, remote));
        }

        #[cfg(feature = "checksum")]
        fn spawn_checksum(&self, job: super::ChecksumRequest, cookie: CompletionCookie) {
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| checksum_and_post(job, cookie, done, remote));
        }

        #[cfg(feature = "crypto")]
        fn spawn_crypto(&self, job: super::CpuCrypto, cookie: CompletionCookie) {
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| crypto_and_post(&job, cookie, done, remote));
        }

        #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
        fn spawn_transform(&self, job: super::CpuTransform, cookie: CompletionCookie) {
            let (done, remote) = (self.done, self.remote);
            self.scope.spawn(move |_| transform_and_post(&job, cookie, done, remote));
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

        /// Whether rayon takes closures.
        pub(crate) fn takes_closures(&self) -> bool {
            self.spawner.closures().is_some()
        }

        /// Counts a closure, which the caller must then
        /// [`offload`](Self::offload), unless rayon has its most.
        pub(crate) fn claim_closure(&self) -> bool {
            self.spawner.closures().is_some_and(Closures::claim)
        }

        /// Whether this engine's own operations can keep a closure waiting: each of
        /// the threads that take closures has one to run.
        pub(crate) fn crowded(&self) -> bool {
            self.spawner.closures().is_some_and(|closures| self.outstanding >= closures.most)
        }

        /// Hands a [claimed](Self::claim_closure) closure to rayon.
        pub(crate) fn offload(&self, closure: crate::offload::Closure) {
            self.spawner.spawn_closure(closure);
        }

        /// Hands a [claimed](Self::claim_closure) closure to rayon as the operation
        /// `cookie`. `false` if rayon takes none, and the closure is gone.
        pub(crate) fn offload_operation(
            &mut self,
            cookie: CompletionCookie,
            closure: crate::offload::Erased,
        ) -> bool {
            let taken = self.spawner.spawn_offload(closure, cookie);
            self.outstanding = self.outstanding.saturating_add(usize::from(taken));
            taken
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
            super::supports_feature(kind)
                && coverage::native(Backend::CpuBound, Os::CURRENT).contains(kind)
        }

        fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
            if let Request::MemCopy { copy } = *request
                && copy.len() > INLINE_COPY_MAX
            {
                self.outstanding = self.outstanding.saturating_add(1);
                self.spawner.spawn_copy(copy, cookie);
                return Start::Accepted;
            }
            #[cfg(feature = "compression")]
            if let Request::Compression(comp) = *request
                && !comp.fits_inline()
            {
                self.outstanding = self.outstanding.saturating_add(1);
                self.spawner.spawn_compression(comp, cookie);
                return Start::Accepted;
            }
            #[cfg(feature = "checksum")]
            if let Request::Checksum(csum) = *request
                && !csum.fits_inline()
            {
                self.outstanding = self.outstanding.saturating_add(1);
                self.spawner.spawn_checksum(csum, cookie);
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
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            if let Request::Transform(job) = *request
                && !job.fits_inline()
            {
                self.outstanding = self.outstanding.saturating_add(1);
                self.spawner.spawn_transform(job.into_owned(), cookie);
                return Start::Accepted;
            }
            Start::Declined
        }

        /// Only a closure looks at its slot's state. A copy runs to its end: it is
        /// bounded, as `Inline`'s is.
        fn cancel(&mut self, cookie: CompletionCookie) {
            self.spawner.withdraw(cookie);
        }

        fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
            while let Ok(event) = self.results.try_recv() {
                self.received(event, out);
            }
            Ok(())
        }
    }

    #[cfg(feature = "compression")]
    fn compression_and_post(
        job: super::CompressionRequest,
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

    #[cfg(feature = "checksum")]
    fn checksum_and_post(
        job: super::ChecksumRequest,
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

    #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
    fn transform_and_post(
        job: &super::CpuTransform,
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
