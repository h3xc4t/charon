//! CryptoKit, `CommonCrypto` and `Security.framework` primitives for the
//! QUIC rustls provider (`quic` feature, macOS).
//!
//! FFI only: [`crate::quic::provider`] assembles the provider from these
//! calls. CryptoKit has no C interface, so SHA-2, HMAC, AES-GCM, ECDH
//! (P-256, P-384, X25519) and ECDSA go through the Swift shim
//! `cryptokit.swift`, which build.rs compiles and links. RSA comes from
//! Security.framework through `security-framework-sys` and
//! `core-foundation-sys`. The AES block for header protection is `CCCrypt`
//! from `CommonCryptor.h`, declared here because `CommonCrypto` has no
//! maintained bindings. Cross-target Clippy does not link, so these
//! declarations are checked only by a native macOS build.
//!
//! CryptoKit returns AES-GCM output, shared secrets and generated scalars as
//! `Data` it allocates on each call, so sealing or opening a packet
//! allocates inside CryptoKit. It does not zero those buffers; charon
//! zeroes its own copies of keys and secrets.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{self, NonNull};
use std::sync::{Mutex, PoisonError};

use core_foundation_sys::base::{CFIndex, CFRelease, CFTypeRef};
use core_foundation_sys::data::{CFDataCreate, CFDataGetBytePtr, CFDataGetLength, CFDataRef};
use core_foundation_sys::dictionary::{
    CFDictionaryCreate, CFDictionaryGetValue, kCFTypeDictionaryKeyCallBacks,
    kCFTypeDictionaryValueCallBacks,
};
use core_foundation_sys::error::{CFErrorGetCode, CFErrorRef};
use core_foundation_sys::number::{
    CFNumberCreate, CFNumberGetValue, CFNumberRef, kCFNumberSInt32Type,
};
use security_framework_sys::item::{
    kSecAttrKeyClass, kSecAttrKeyClassPrivate, kSecAttrKeyClassPublic, kSecAttrKeySizeInBits,
    kSecAttrKeyType, kSecAttrKeyTypeRSA,
};
use security_framework_sys::key::{
    SecKeyAlgorithm, SecKeyCopyAttributes, SecKeyCreateSignature, SecKeyCreateWithData,
    SecKeyVerifySignature, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,
    kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA384,
    kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA512,
    kSecKeyAlgorithmRSASignatureMessagePSSSHA256, kSecKeyAlgorithmRSASignatureMessagePSSSHA384,
    kSecKeyAlgorithmRSASignatureMessagePSSSHA512,
};
use security_framework_sys::random::{SecRandomCopyBytes, kSecRandomDefault};
use zeroize::Zeroizing;

use crate::quic::provider::{Curve, Digest, Group, OsFailure, SignKind, VerifyKind};

/// `kCCEncrypt`, `kCCAlgorithmAES`, `kCCOptionECBMode` (`CommonCryptor.h`).
const CC_ENCRYPT: u32 = 0;
const CC_AES: u32 = 0;
const CC_ECB_MODE: u32 = 2;

unsafe extern "C" {
    fn CCCrypt(
        op: u32,
        alg: u32,
        options: u32,
        key: *const c_void,
        key_len: usize,
        iv: *const c_void,
        data_in: *const c_void,
        data_in_len: usize,
        data_out: *mut c_void,
        data_out_available: usize,
        data_out_moved: *mut usize,
    ) -> i32;
}

// The CryptoKit shim (`cryptokit.swift`), linked by build.rs on a macOS
// host. Every pointer is non-null and covers its paired length (an empty
// slice passes its dangling pointer); the shim keeps no pointer past its
// return and returns 0 on success. Codes are those of `digest_code`,
// `curve_code` and `group_code`.
unsafe extern "C" {
    fn charon_hash_new(digest: i32) -> *mut c_void;
    fn charon_hash_update(handle: *mut c_void, data: *const u8, len: usize);
    fn charon_hash_copy(handle: *mut c_void) -> *mut c_void;
    fn charon_hash_finish(handle: *mut c_void, out: *mut u8, len: usize) -> i32;
    fn charon_hash_free(handle: *mut c_void);
    fn charon_hmac(
        digest: i32,
        key: *const u8,
        key_len: usize,
        parts: *const *const u8,
        lens: *const usize,
        count: usize,
        out: *mut u8,
        out_len: usize,
    ) -> i32;
    fn charon_gcm_seal(
        key: *const u8,
        key_len: usize,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        buf: *mut u8,
        len: usize,
        tag: *mut u8,
    ) -> i32;
    fn charon_gcm_open(
        key: *const u8,
        key_len: usize,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        buf: *mut u8,
        len: usize,
        tag: *const u8,
    ) -> i32;
    fn charon_ecdh_generate(
        group: i32,
        scalar: *mut u8,
        scalar_len: usize,
        share: *mut u8,
        share_len: usize,
    ) -> i32;
    fn charon_ecdh_agree(
        group: i32,
        scalar: *const u8,
        scalar_len: usize,
        peer: *const u8,
        peer_len: usize,
        secret: *mut u8,
        secret_len: usize,
    ) -> i32;
    fn charon_ecdsa_verify(
        curve: i32,
        digest: i32,
        point: *const u8,
        point_len: usize,
        message: *const u8,
        message_len: usize,
        signature: *const u8,
        signature_len: usize,
    ) -> i32;
    fn charon_ecdsa_check(curve: i32, scalar: *const u8, scalar_len: usize) -> i32;
    fn charon_ecdsa_sign(
        curve: i32,
        digest: i32,
        scalar: *const u8,
        scalar_len: usize,
        message: *const u8,
        message_len: usize,
        signature: *mut u8,
        capacity: usize,
        written: *mut usize,
    ) -> i32;
}

const fn digest_code(digest: Digest) -> i32 {
    match digest {
        Digest::Sha256 => 0,
        Digest::Sha384 => 1,
        Digest::Sha512 => 2,
    }
}

const fn curve_code(curve: Curve) -> i32 {
    match curve {
        Curve::P256 => 0,
        Curve::P384 => 1,
    }
}

const fn group_code(group: Group) -> i32 {
    match group {
        Group::P256 => 0,
        Group::P384 => 1,
        Group::X25519 => 2,
    }
}

/// AES block and GCM tag bytes.
const BLOCK: usize = 16;

/// `CCCrypt` and the shim both return 0 on success.
const fn status(step: &'static str, code: i32) -> Result<(), OsFailure> {
    if code == 0 { Ok(()) } else { Err(OsFailure { step, code }) }
}

/// An incremental SHA-2 computation: a shim handle, freed on drop.
pub(crate) struct HashState(NonNull<c_void>);

// SAFETY: this value alone owns the handle. `update` takes `&mut self`;
// `fork` and `finish` only read the Swift digest value, which concurrent
// readers may share, and Swift reference counting is atomic.
unsafe impl Send for HashState {}
// SAFETY: as above.
unsafe impl Sync for HashState {}

impl HashState {
    pub(crate) fn new(digest: Digest) -> Result<Self, OsFailure> {
        // SAFETY: no pointer arguments; the result is an owned handle or null.
        let handle = unsafe { charon_hash_new(digest_code(digest)) };
        NonNull::new(handle).map(Self).ok_or(OsFailure { step: "SHA-2 start", code: 0 })
    }

    #[expect(clippy::unnecessary_wraps, reason = "the CNG backend's signature, which can fail")]
    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), OsFailure> {
        // SAFETY: the handle is live; the shim reads `data.len()` bytes.
        unsafe { charon_hash_update(self.0.as_ptr(), data.as_ptr(), data.len()) };
        Ok(())
    }

    pub(crate) fn fork(&self) -> Result<Self, OsFailure> {
        // SAFETY: the handle is live; the result is a new owned handle.
        let copy = unsafe { charon_hash_copy(self.0.as_ptr()) };
        NonNull::new(copy).map(Self).ok_or(OsFailure { step: "SHA-2 copy", code: 0 })
    }

    /// Write the digest into `out`, which must be the digest's length.
    pub(crate) fn finish(self, out: &mut [u8]) -> Result<(), OsFailure> {
        // SAFETY: the handle is live; the shim writes `out.len()` bytes and
        // fails unless that is the digest length.
        let code = unsafe { charon_hash_finish(self.0.as_ptr(), out.as_mut_ptr(), out.len()) };
        status("SHA-2 finish", code)
    }
}

impl Drop for HashState {
    fn drop(&mut self) {
        // SAFETY: the handle is live and freed once, here.
        unsafe { charon_hash_free(self.0.as_ptr()) };
    }
}

/// One-shot digest of `data` into `out`.
pub(crate) fn digest(digest: Digest, data: &[u8], out: &mut [u8]) -> Result<(), OsFailure> {
    let mut state = HashState::new(digest)?;
    state.update(data)?;
    state.finish(out)
}

/// HMAC of the concatenated `parts` into `out`, which must be the digest's
/// length.
pub(crate) fn hmac(
    digest: Digest,
    key: &[u8],
    parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), OsFailure> {
    // HMAC runs only for HKDF during the handshake and key updates, so these
    // two small vectors are not per-packet allocations.
    let starts: Vec<*const u8> = parts.iter().map(|part| part.as_ptr()).collect();
    let lens: Vec<usize> = parts.iter().map(|part| part.len()).collect();
    // SAFETY: the key and `out` cover their lengths; both arrays hold
    // `parts.len()` entries, each start covering its length.
    let code = unsafe {
        charon_hmac(
            digest_code(digest),
            key.as_ptr(),
            key.len(),
            starts.as_ptr(),
            lens.as_ptr(),
            parts.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    status("HMAC", code)
}

const fn aes_key_len(step: &'static str, key: &[u8]) -> Result<(), OsFailure> {
    match key.len() {
        16 | 32 => Ok(()),
        _ => Err(OsFailure { step, code: 0 }),
    }
}

/// An AES-128-GCM or AES-256-GCM key; the shim keeps no state between calls.
pub(crate) struct GcmKey(Zeroizing<Vec<u8>>);

impl GcmKey {
    pub(crate) fn new(key: &[u8]) -> Result<Self, OsFailure> {
        aes_key_len("GCM key length", key)?;
        Ok(Self(Zeroizing::new(key.to_vec())))
    }

    /// Encrypt `buf` in place and write the tag.
    pub(crate) fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; BLOCK],
    ) -> Result<(), OsFailure> {
        // SAFETY: every pointer covers its paired length (the nonce 12 bytes,
        // the tag 16); the shim reads all of `buf` before writing it back.
        let code = unsafe {
            charon_gcm_seal(
                self.0.as_ptr(),
                self.0.len(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                buf.as_mut_ptr(),
                buf.len(),
                tag.as_mut_ptr(),
            )
        };
        status("AES-GCM seal", code)
    }

    /// Decrypt `buf` in place after checking `tag`. On failure `buf` is
    /// zeroed; CryptoKit returns no plaintext unless the tag matches.
    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; BLOCK],
    ) -> Result<(), OsFailure> {
        // SAFETY: as in `seal`.
        let code = unsafe {
            charon_gcm_open(
                self.0.as_ptr(),
                self.0.len(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                buf.as_mut_ptr(),
                buf.len(),
                tag.as_ptr(),
            )
        };
        let result = status("AES-GCM open", code);
        if result.is_err() {
            buf.fill(0);
        }
        result
    }
}

/// An AES key for single-block ECB encryption (QUIC header protection).
pub(crate) struct BlockKey(Zeroizing<Vec<u8>>);

impl BlockKey {
    pub(crate) fn new(key: &[u8]) -> Result<Self, OsFailure> {
        aes_key_len("AES key length", key)?;
        Ok(Self(Zeroizing::new(key.to_vec())))
    }

    pub(crate) fn encrypt(&self, block: &[u8; BLOCK]) -> Result<[u8; BLOCK], OsFailure> {
        let mut out = [0_u8; BLOCK];
        let mut moved = 0_usize;
        // SAFETY: one-shot ECB without padding over one block; no IV, no
        // state kept between calls.
        let code = unsafe {
            CCCrypt(
                CC_ENCRYPT,
                CC_AES,
                CC_ECB_MODE,
                self.0.as_ptr().cast(),
                self.0.len(),
                ptr::null(),
                block.as_ptr().cast(),
                BLOCK,
                out.as_mut_ptr().cast(),
                BLOCK,
                &raw mut moved,
            )
        };
        status("CCCrypt ECB", code)?;
        if moved != BLOCK {
            return Err(OsFailure { step: "CCCrypt ECB length", code: 0 });
        }
        Ok(out)
    }
}

/// An owned CoreFoundation object, released on drop.
struct Cf(CFTypeRef);

impl Drop for Cf {
    fn drop(&mut self) {
        // SAFETY: the reference is owned (a Create or Copy result) and
        // released once.
        unsafe { CFRelease(self.0) };
    }
}

// SAFETY: CoreFoundation retain and release are thread-safe, and the
// objects held here (keys, data) are immutable after creation.
unsafe impl Send for Cf {}

impl Cf {
    /// Take ownership of a Create or Copy result, or turn a null result and
    /// its `CFError` into a failure.
    fn owned(step: &'static str, object: CFTypeRef, error: CFErrorRef) -> Result<Self, OsFailure> {
        let code = if error.is_null() {
            0
        } else {
            let error = Self(error.cast());
            // SAFETY: `error` is a live CFError.
            let code = unsafe { CFErrorGetCode(error.0.cast_mut().cast()) };
            i32::try_from(code).unwrap_or(0)
        };
        if object.is_null() { Err(OsFailure { step, code }) } else { Ok(Self(object)) }
    }

    fn data(bytes: &[u8]) -> Result<Self, OsFailure> {
        let len =
            CFIndex::try_from(bytes.len()).map_err(|_| OsFailure { step: "CFData", code: 0 })?;
        // SAFETY: CFDataCreate copies `len` bytes.
        let data = unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), len) };
        Self::owned("CFDataCreate", data.cast(), ptr::null_mut())
    }

    fn bytes(&self) -> Vec<u8> {
        let data: CFDataRef = self.0.cast();
        // SAFETY: `data` is a live CFData; its bytes stay valid while it lives.
        let len = usize::try_from(unsafe { CFDataGetLength(data) }).unwrap_or(0);
        // SAFETY: as above.
        let start = unsafe { CFDataGetBytePtr(data) };
        if start.is_null() {
            return Vec::new();
        }
        // SAFETY: CFData guarantees `len` readable bytes at `start`.
        unsafe { core::slice::from_raw_parts(start, len) }.to_vec()
    }
}

/// RSA key attributes: type, class and size. The size is required by the
/// API but ignored for imported keys; [`key_bits`] reads the real size.
fn rsa_attributes(private: bool) -> Result<Cf, OsFailure> {
    // SAFETY: reading Security.framework's constant CFString statics.
    let class = unsafe { if private { kSecAttrKeyClassPrivate } else { kSecAttrKeyClassPublic } };
    let bits = 2048_i32;
    // SAFETY: CFNumberCreate copies the 32-bit value.
    let size =
        unsafe { CFNumberCreate(ptr::null(), kCFNumberSInt32Type, ptr::from_ref(&bits).cast()) };
    let size = Cf::owned("CFNumberCreate", size.cast(), ptr::null_mut())?;
    // SAFETY: reading Security.framework's constant CFString statics.
    let keys: [CFTypeRef; 3] =
        unsafe { [kSecAttrKeyType.cast(), kSecAttrKeyClass.cast(), kSecAttrKeySizeInBits.cast()] };
    // SAFETY: as above.
    let key_type = unsafe { kSecAttrKeyTypeRSA };
    let values: [CFTypeRef; 3] = [key_type.cast(), class.cast(), size.0];
    // SAFETY: three keys and values, retained by the dictionary with the
    // CFType callbacks.
    let dict = unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            3,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    Cf::owned("CFDictionaryCreate", dict.cast(), ptr::null_mut())
}

/// An RSA `SecKey` from its PKCS#1 encoding.
fn rsa_key(der: &[u8], private: bool) -> Result<Cf, OsFailure> {
    let data = Cf::data(der)?;
    let attrs = rsa_attributes(private)?;
    let mut error: CFErrorRef = ptr::null_mut();
    // SAFETY: data and attributes are live; the result is a Create result.
    let key = unsafe { SecKeyCreateWithData(data.0.cast(), attrs.0.cast(), &raw mut error) };
    Cf::owned("SecKeyCreateWithData", key.cast(), error)
}

/// Field and scalar bytes.
const fn field_len(curve: Curve) -> usize {
    match curve {
        Curve::P256 => 32,
        Curve::P384 => 48,
    }
}

/// An uncompressed SEC1 point, `04 || X || Y`.
const fn point_len(curve: Curve) -> usize {
    match curve {
        Curve::P256 => 65,
        Curve::P384 => 97,
    }
}

fn check_point(curve: Curve, point: &[u8]) -> Result<(), OsFailure> {
    if point.len() == point_len(curve) && point.first() == Some(&0x04) {
        Ok(())
    } else {
        Err(OsFailure { step: "EC point form", code: 0 })
    }
}

/// Scalar and shared-secret bytes.
const fn scalar_len(group: Group) -> usize {
    match group {
        Group::P256 => field_len(Curve::P256),
        Group::P384 => field_len(Curve::P384),
        Group::X25519 => 32,
    }
}

/// Public share bytes.
const fn share_len(group: Group) -> usize {
    match group {
        Group::P256 => point_len(Curve::P256),
        Group::P384 => point_len(Curve::P384),
        Group::X25519 => 32,
    }
}

/// An ephemeral key-exchange private key: the raw scalar CryptoKit takes.
pub(crate) struct EcdhKey {
    group: Group,
    scalar: Zeroizing<Vec<u8>>,
}

impl EcdhKey {
    /// A fresh key pair and its public share: `04 || X || Y` on a NIST curve,
    /// the RFC 7748 u-coordinate for X25519.
    pub(crate) fn generate(group: Group) -> Result<(Self, Vec<u8>), OsFailure> {
        let mut scalar = Zeroizing::new(alloc::vec![0_u8; scalar_len(group)]);
        let mut share = alloc::vec![0_u8; share_len(group)];
        // SAFETY: both buffers cover their lengths.
        let code = unsafe {
            charon_ecdh_generate(
                group_code(group),
                scalar.as_mut_ptr(),
                scalar.len(),
                share.as_mut_ptr(),
                share.len(),
            )
        };
        status("ECDH key generation", code)?;
        Ok((Self { group, scalar }, share))
    }

    /// The raw shared secret with `peer`: the x-coordinate, big-endian, on a
    /// NIST curve; the RFC 7748 output for X25519, whose all-zero result the
    /// caller refuses.
    pub(crate) fn agree(self, peer: &[u8]) -> Result<Vec<u8>, OsFailure> {
        let masked: [u8; 32];
        let peer = match self.group {
            Group::P256 => {
                check_point(Curve::P256, peer)?;
                peer
            }
            Group::P384 => {
                check_point(Curve::P384, peer)?;
                peer
            }
            Group::X25519 => {
                let mut share: [u8; 32] = peer
                    .try_into()
                    .map_err(|_| OsFailure { step: "X25519 share length", code: 0 })?;
                // RFC 7748 §5: the receiver masks the top bit of the u-coordinate.
                share[31] &= 0x7f;
                masked = share;
                &masked[..]
            }
        };
        let mut secret = Zeroizing::new(alloc::vec![0_u8; scalar_len(self.group)]);
        // SAFETY: the scalar, peer share and secret buffer cover their
        // lengths.
        let code = unsafe {
            charon_ecdh_agree(
                group_code(self.group),
                self.scalar.as_ptr(),
                self.scalar.len(),
                peer.as_ptr(),
                peer.len(),
                secret.as_mut_ptr(),
                secret.len(),
            )
        };
        status("ECDH agreement", code)?;
        Ok(secret.to_vec())
    }
}

#[cfg(test)]
impl EcdhKey {
    /// A fixed key, for known-answer tests: scalar `d`. CryptoKit derives the
    /// public share itself, so `_share` is unused here.
    pub(crate) fn from_private(group: Group, d: &[u8], _share: &[u8]) -> Result<Self, OsFailure> {
        if d.len() != scalar_len(group) {
            return Err(OsFailure { step: "ECDH scalar length", code: 0 });
        }
        Ok(Self { group, scalar: Zeroizing::new(d.to_vec()) })
    }
}

/// Accepted RSA modulus sizes for verification, in bits.
const RSA_BITS: core::ops::RangeInclusive<i32> = 2048..=8192;

/// The key's size in bits, from its attributes.
fn key_bits(key: &Cf) -> Result<i32, OsFailure> {
    // SAFETY: `key` is a live SecKey; the result is a Copy result.
    let attrs = unsafe { SecKeyCopyAttributes(key.0.cast_mut().cast()) };
    let attrs = Cf::owned("SecKeyCopyAttributes", attrs.cast(), ptr::null_mut())?;
    // SAFETY: the dictionary is live; the value is borrowed from it.
    let size = unsafe { CFDictionaryGetValue(attrs.0.cast(), kSecAttrKeySizeInBits.cast()) };
    let mut bits = 0_i32;
    let size: CFNumberRef = size.cast();
    // SAFETY: a null check first; the value is a CFNumber held by `attrs`.
    let ok = !size.is_null()
        && unsafe { CFNumberGetValue(size, kCFNumberSInt32Type, ptr::from_mut(&mut bits).cast()) };
    if ok { Ok(bits) } else { Err(OsFailure { step: "key size attribute", code: 0 }) }
}

fn rsa_algorithm(kind: VerifyKind) -> Result<SecKeyAlgorithm, OsFailure> {
    // SAFETY: reading Security.framework's constant algorithm statics.
    let algorithm = unsafe {
        match kind {
            VerifyKind::Ecdsa(..) => return Err(OsFailure { step: "RSA algorithm", code: 0 }),
            VerifyKind::RsaPss(Digest::Sha256) => kSecKeyAlgorithmRSASignatureMessagePSSSHA256,
            VerifyKind::RsaPss(Digest::Sha384) => kSecKeyAlgorithmRSASignatureMessagePSSSHA384,
            VerifyKind::RsaPss(Digest::Sha512) => kSecKeyAlgorithmRSASignatureMessagePSSSHA512,
            VerifyKind::RsaPkcs1(Digest::Sha256) => {
                kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256
            }
            VerifyKind::RsaPkcs1(Digest::Sha384) => {
                kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA384
            }
            VerifyKind::RsaPkcs1(Digest::Sha512) => {
                kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA512
            }
        }
    };
    Ok(algorithm)
}

/// Check `signature` over `message` with `public_key` as rustls supplies it
/// (an uncompressed point and a DER signature for ECDSA, a PKCS#1
/// `RSAPublicKey` for RSA). ECDSA with SHA-512 is refused: no ECDSA scheme
/// the provider offers uses it.
pub(crate) fn verify(
    kind: VerifyKind,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), OsFailure> {
    let (curve, digest) = match kind {
        VerifyKind::Ecdsa(_, Digest::Sha512) => {
            return Err(OsFailure { step: "ECDSA digest", code: 0 });
        }
        VerifyKind::Ecdsa(curve, digest) => (curve, digest),
        VerifyKind::RsaPss(_) | VerifyKind::RsaPkcs1(_) => {
            return rsa_verify(kind, public_key, message, signature);
        }
    };
    check_point(curve, public_key)?;
    // SAFETY: the point, message and signature cover their lengths.
    let code = unsafe {
        charon_ecdsa_verify(
            curve_code(curve),
            digest_code(digest),
            public_key.as_ptr(),
            public_key.len(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };
    status("ECDSA verify", code)
}

fn rsa_verify(
    kind: VerifyKind,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), OsFailure> {
    let algorithm = rsa_algorithm(kind)?;
    let key = rsa_key(public_key, false)?;
    if !RSA_BITS.contains(&key_bits(&key)?) {
        return Err(OsFailure { step: "RSA modulus size", code: 0 });
    }
    let message = Cf::data(message)?;
    let signature = Cf::data(signature)?;
    let mut error: CFErrorRef = ptr::null_mut();
    // SAFETY: the key and both data objects are live.
    let ok = unsafe {
        SecKeyVerifySignature(
            key.0.cast_mut().cast(),
            algorithm,
            message.0.cast(),
            signature.0.cast(),
            &raw mut error,
        )
    };
    let failure = Cf::owned("SecKeyVerifySignature", ptr::null(), error).err();
    if ok == 0 {
        Err(failure.unwrap_or(OsFailure { step: "SecKeyVerifySignature", code: 0 }))
    } else {
        Ok(())
    }
}

/// The key family and size of an imported key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum KeyFamily {
    Ecdsa(Curve),
    Rsa,
}

/// An imported private signing key.
pub(crate) struct SignKey(Signer);

enum Signer {
    /// A raw P-256 or P-384 scalar for CryptoKit.
    Ecdsa { curve: Curve, scalar: Zeroizing<Vec<u8>> },
    /// A Security.framework RSA key.
    Rsa(Mutex<Cf>),
}

/// The largest DER ECDSA signature: P-384, two 49-byte integers.
const ECDSA_DER_MAX: usize = 104;

const OID_EC_PUBLIC_KEY: pkcs8::ObjectIdentifier =
    pkcs8::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_RSA_ENCRYPTION: pkcs8::ObjectIdentifier =
    pkcs8::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_P256: pkcs8::ObjectIdentifier =
    pkcs8::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: pkcs8::ObjectIdentifier = pkcs8::ObjectIdentifier::new_unwrap("1.3.132.0.34");

fn der_failure(step: &'static str) -> impl FnOnce(pkcs8::der::Error) -> OsFailure {
    move |_| OsFailure { step, code: 0 }
}

impl SignKey {
    /// Import an unencrypted PKCS#8 `PrivateKeyInfo`. An EC key is kept as
    /// its SEC1 scalar, which CryptoKit checks here; an embedded public point
    /// is ignored.
    pub(crate) fn from_pkcs8(der: &[u8]) -> Result<(Self, KeyFamily), OsFailure> {
        use pkcs8::der::Decode as _;

        let info = pkcs8::PrivateKeyInfoRef::from_der(der).map_err(der_failure("PKCS#8"))?;
        let private = info.private_key.as_bytes();
        let oid = info.algorithm.oid;
        if oid == OID_RSA_ENCRYPTION {
            // The PKCS#8 payload is the PKCS#1 `RSAPrivateKey` Security wants.
            let key = rsa_key(private, true)?;
            return Ok((Self(Signer::Rsa(Mutex::new(key))), KeyFamily::Rsa));
        }
        if oid != OID_EC_PUBLIC_KEY {
            return Err(OsFailure { step: "PKCS#8 algorithm", code: 0 });
        }
        let ec = sec1::EcPrivateKey::from_der(private).map_err(der_failure("SEC1"))?;
        let curve_oid = match info.algorithm.parameters {
            Some(params) => {
                params.decode_as::<pkcs8::ObjectIdentifier>().map_err(der_failure("EC curve"))?
            }
            None => ec
                .parameters
                .and_then(sec1::EcParameters::named_curve)
                .ok_or(OsFailure { step: "EC curve", code: 0 })?,
        };
        let curve = match curve_oid {
            OID_P256 => Curve::P256,
            OID_P384 => Curve::P384,
            _ => return Err(OsFailure { step: "EC curve", code: 0 }),
        };
        // SAFETY: the scalar covers its length.
        let code = unsafe {
            charon_ecdsa_check(curve_code(curve), ec.private_key.as_ptr(), ec.private_key.len())
        };
        status("EC private key", code)?;
        let scalar = Zeroizing::new(ec.private_key.to_vec());
        Ok((Self(Signer::Ecdsa { curve, scalar }), KeyFamily::Ecdsa(curve)))
    }

    /// Sign `message`; ECDSA signatures are returned as DER.
    pub(crate) fn sign(&self, kind: SignKind, message: &[u8]) -> Result<Vec<u8>, OsFailure> {
        match (&self.0, kind) {
            (Signer::Ecdsa { curve, scalar }, SignKind::Ecdsa(digest)) => {
                ecdsa_sign(*curve, scalar, digest, message)
            }
            (Signer::Rsa(key), SignKind::RsaPss(digest)) => rsa_sign(key, digest, message),
            (Signer::Ecdsa { .. }, SignKind::RsaPss(_)) | (Signer::Rsa(_), SignKind::Ecdsa(_)) => {
                Err(OsFailure { step: "signature kind", code: 0 })
            }
        }
    }
}

fn ecdsa_sign(
    curve: Curve,
    scalar: &[u8],
    digest: Digest,
    message: &[u8],
) -> Result<Vec<u8>, OsFailure> {
    let mut der = [0_u8; ECDSA_DER_MAX];
    let mut written = 0_usize;
    // SAFETY: the scalar, message and signature buffer cover their lengths;
    // the shim writes at most `der.len()` bytes and their count.
    let code = unsafe {
        charon_ecdsa_sign(
            curve_code(curve),
            digest_code(digest),
            scalar.as_ptr(),
            scalar.len(),
            message.as_ptr(),
            message.len(),
            der.as_mut_ptr(),
            der.len(),
            &raw mut written,
        )
    };
    status("ECDSA sign", code)?;
    der.get(..written)
        .map(<[u8]>::to_vec)
        .ok_or(OsFailure { step: "ECDSA signature length", code: 0 })
}

fn rsa_sign(key: &Mutex<Cf>, digest: Digest, message: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let algorithm = rsa_algorithm(VerifyKind::RsaPss(digest))?;
    let message = Cf::data(message)?;
    let key = key.lock().unwrap_or_else(PoisonError::into_inner);
    let mut error: CFErrorRef = ptr::null_mut();
    // SAFETY: the key and message are live; the result is a Create result.
    let signature = unsafe {
        SecKeyCreateSignature(key.0.cast_mut().cast(), algorithm, message.0.cast(), &raw mut error)
    };
    Ok(Cf::owned("SecKeyCreateSignature", signature.cast(), error)?.bytes())
}

/// Fill `buf` from the system random source.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), OsFailure> {
    // SAFETY: Security writes `buf.len()` bytes.
    let code = unsafe { SecRandomCopyBytes(kSecRandomDefault, buf.len(), buf.as_mut_ptr().cast()) };
    if code == 0 { Ok(()) } else { Err(OsFailure { step: "SecRandomCopyBytes", code }) }
}
