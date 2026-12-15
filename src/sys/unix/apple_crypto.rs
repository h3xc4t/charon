//! `CommonCrypto`, `Security.framework` and CryptoKit primitives for the
//! QUIC rustls provider (`quic` feature, macOS).
//!
//! FFI only: [`crate::quic::provider`] assembles the provider from these
//! calls. CryptoKit has no C interface, so X25519 goes through the Swift
//! shim `cryptokit.swift`, which build.rs compiles and links.
//! Security.framework comes through `security-framework-sys` and
//! `core-foundation-sys`; `CommonCrypto` has no maintained bindings, so its
//! few functions are declared here from `CommonDigest.h`, `CommonHMAC.h`,
//! `CommonCryptor.h` and the exported but private `CommonCryptorSPI.h`
//! (`CCCryptorGCMOneshot*`, macOS 10.13 and later). Cross-target Clippy
//! does not link, so these declarations are checked only by a native
//! macOS build.

use alloc::vec::Vec;
use core::ffi::{c_int, c_void};
use core::ptr;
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
    kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyTypeRSA,
};
use security_framework_sys::key::{
    SecKeyAlgorithm, SecKeyCopyAttributes, SecKeyCopyExternalRepresentation,
    SecKeyCopyKeyExchangeResult, SecKeyCopyPublicKey, SecKeyCreateRandomKey, SecKeyCreateSignature,
    SecKeyCreateWithData, SecKeyVerifySignature, kSecKeyAlgorithmECDHKeyExchangeStandard,
    kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
    kSecKeyAlgorithmECDSASignatureMessageX962SHA384,
    kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,
    kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA384,
    kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA512,
    kSecKeyAlgorithmRSASignatureMessagePSSSHA256, kSecKeyAlgorithmRSASignatureMessagePSSSHA384,
    kSecKeyAlgorithmRSASignatureMessagePSSSHA512,
};
use security_framework_sys::random::{SecRandomCopyBytes, kSecRandomDefault};
use zeroize::Zeroizing;

use crate::quic::provider::{Curve, Digest, Group, OsFailure, SignKind, VerifyKind};

/// `CC_SHA256_CTX` (`CommonDigest.h`): `CC_LONG count[2], hash[8], wbuf[16]`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Sha256Ctx([u32; 26]);

/// `CC_SHA512_CTX` (`CommonDigest.h`): `CC_LONG64 count[2], hash[8], wbuf[16]`;
/// also the SHA-384 state.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Sha512Ctx([u64; 26]);

/// `CCHmacContext` (`CommonHMAC.h`): `uint32_t ctx[CC_HMAC_CONTEXT_SIZE]`,
/// with `CC_HMAC_CONTEXT_SIZE` 96.
#[repr(C)]
struct HmacCtx([u32; 96]);

const _: () = assert!(size_of::<Sha256Ctx>() == 104);
const _: () = assert!(size_of::<Sha512Ctx>() == 208);
const _: () = assert!(size_of::<HmacCtx>() == 384);

/// `kCCHmacAlgSHA256`, `kCCHmacAlgSHA384`, `kCCHmacAlgSHA512` (`CommonHMAC.h`).
const HMAC_SHA256: u32 = 2;
const HMAC_SHA384: u32 = 3;
const HMAC_SHA512: u32 = 4;
/// `kCCEncrypt`, `kCCAlgorithmAES`, `kCCOptionECBMode`, `kCCSuccess`
/// (`CommonCryptor.h`).
const CC_ENCRYPT: u32 = 0;
const CC_AES: u32 = 0;
const CC_ECB_MODE: u32 = 2;
const CC_SUCCESS: i32 = 0;

unsafe extern "C" {
    fn CC_SHA256_Init(ctx: *mut Sha256Ctx) -> c_int;
    fn CC_SHA256_Update(ctx: *mut Sha256Ctx, data: *const c_void, len: u32) -> c_int;
    fn CC_SHA256_Final(md: *mut u8, ctx: *mut Sha256Ctx) -> c_int;
    fn CC_SHA384_Init(ctx: *mut Sha512Ctx) -> c_int;
    fn CC_SHA384_Update(ctx: *mut Sha512Ctx, data: *const c_void, len: u32) -> c_int;
    fn CC_SHA384_Final(md: *mut u8, ctx: *mut Sha512Ctx) -> c_int;
    fn CC_SHA512_Init(ctx: *mut Sha512Ctx) -> c_int;
    fn CC_SHA512_Update(ctx: *mut Sha512Ctx, data: *const c_void, len: u32) -> c_int;
    fn CC_SHA512_Final(md: *mut u8, ctx: *mut Sha512Ctx) -> c_int;

    fn CCHmacInit(ctx: *mut HmacCtx, algorithm: u32, key: *const c_void, key_len: usize);
    fn CCHmacUpdate(ctx: *mut HmacCtx, data: *const c_void, len: usize);
    fn CCHmacFinal(ctx: *mut HmacCtx, mac: *mut c_void);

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

    fn CCCryptorGCMOneshotEncrypt(
        alg: u32,
        key: *const c_void,
        key_len: usize,
        iv: *const c_void,
        iv_len: usize,
        aad: *const c_void,
        aad_len: usize,
        data_in: *const c_void,
        data_in_len: usize,
        cipher_out: *mut c_void,
        tag_out: *mut c_void,
        tag_len: usize,
    ) -> i32;

    fn CCCryptorGCMOneshotDecrypt(
        alg: u32,
        key: *const c_void,
        key_len: usize,
        iv: *const c_void,
        iv_len: usize,
        aad: *const c_void,
        aad_len: usize,
        data_in: *const c_void,
        data_in_len: usize,
        data_out: *mut c_void,
        tag_in: *const c_void,
        tag_len: usize,
    ) -> i32;
}

/// Largest input one `CC_SHA*_Update` call takes (`CC_LONG`).
const CHUNK: usize = 1 << 30;
/// AES block and GCM tag bytes.
const BLOCK: usize = 16;

const fn cc(step: &'static str, code: i32) -> Result<(), OsFailure> {
    if code == CC_SUCCESS { Ok(()) } else { Err(OsFailure { step, code }) }
}

fn len32(step: &'static str, len: usize) -> Result<u32, OsFailure> {
    u32::try_from(len).map_err(|_| OsFailure { step, code: 0 })
}

/// An incremental SHA-2 computation; forking copies the context.
#[derive(Clone)]
pub(crate) enum HashState {
    Sha256(Sha256Ctx),
    Sha384(Sha512Ctx),
    Sha512(Sha512Ctx),
}

impl HashState {
    #[expect(clippy::unnecessary_wraps, reason = "the CNG backend's signature, which can fail")]
    pub(crate) fn new(digest: Digest) -> Result<Self, OsFailure> {
        Ok(match digest {
            Digest::Sha256 => {
                let mut ctx = Sha256Ctx([0; 26]);
                // SAFETY: `ctx` has the header's layout and is writable.
                let _one = unsafe { CC_SHA256_Init(&raw mut ctx) };
                Self::Sha256(ctx)
            }
            Digest::Sha384 => {
                let mut ctx = Sha512Ctx([0; 26]);
                // SAFETY: as above.
                let _one = unsafe { CC_SHA384_Init(&raw mut ctx) };
                Self::Sha384(ctx)
            }
            Digest::Sha512 => {
                let mut ctx = Sha512Ctx([0; 26]);
                // SAFETY: as above.
                let _one = unsafe { CC_SHA512_Init(&raw mut ctx) };
                Self::Sha512(ctx)
            }
        })
    }

    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), OsFailure> {
        for chunk in data.chunks(CHUNK) {
            let len = len32("CC_SHA_Update", chunk.len())?;
            let input = chunk.as_ptr().cast::<c_void>();
            let _one = match self {
                // SAFETY: each context is initialised; CommonCrypto reads
                // `len` bytes of input.
                Self::Sha256(ctx) => unsafe { CC_SHA256_Update(ctx, input, len) },
                // SAFETY: as above.
                Self::Sha384(ctx) => unsafe { CC_SHA384_Update(ctx, input, len) },
                // SAFETY: as above.
                Self::Sha512(ctx) => unsafe { CC_SHA512_Update(ctx, input, len) },
            };
        }
        Ok(())
    }

    #[expect(clippy::unnecessary_wraps, reason = "the CNG backend's signature, which can fail")]
    pub(crate) fn fork(&self) -> Result<Self, OsFailure> {
        Ok(self.clone())
    }

    /// Write the digest into `out`, which must be the digest's length.
    pub(crate) fn finish(mut self, out: &mut [u8]) -> Result<(), OsFailure> {
        let want = match self {
            Self::Sha256(_) => 32,
            Self::Sha384(_) => 48,
            Self::Sha512(_) => 64,
        };
        if out.len() != want {
            return Err(OsFailure { step: "CC_SHA_Final length", code: 0 });
        }
        let _one = match &mut self {
            // SAFETY: each context is initialised; `out` holds the digest
            // length.
            Self::Sha256(ctx) => unsafe { CC_SHA256_Final(out.as_mut_ptr(), ctx) },
            // SAFETY: as above.
            Self::Sha384(ctx) => unsafe { CC_SHA384_Final(out.as_mut_ptr(), ctx) },
            // SAFETY: as above.
            Self::Sha512(ctx) => unsafe { CC_SHA512_Final(out.as_mut_ptr(), ctx) },
        };
        Ok(())
    }
}

/// One-shot digest of `data` into `out`.
pub(crate) fn digest(digest: Digest, data: &[u8], out: &mut [u8]) -> Result<(), OsFailure> {
    let mut state = HashState::new(digest)?;
    state.update(data)?;
    state.finish(out)
}

/// HMAC of the concatenated `parts` into `out`.
pub(crate) fn hmac(
    digest: Digest,
    key: &[u8],
    parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), OsFailure> {
    if out.len() != digest.len() {
        return Err(OsFailure { step: "CCHmacFinal length", code: 0 });
    }
    let alg = match digest {
        Digest::Sha256 => HMAC_SHA256,
        Digest::Sha384 => HMAC_SHA384,
        Digest::Sha512 => HMAC_SHA512,
    };
    let mut ctx = Zeroizing::new([0_u32; 96]);
    let ctx = ctx.as_mut_ptr().cast::<HmacCtx>();
    // SAFETY: `ctx` is 384 writable bytes, `CCHmacContext`'s size; the key
    // is read for `key.len()` bytes.
    unsafe { CCHmacInit(ctx, alg, key.as_ptr().cast(), key.len()) };
    for part in parts {
        // SAFETY: the context is initialised; the part is read in full.
        unsafe { CCHmacUpdate(ctx, part.as_ptr().cast(), part.len()) };
    }
    // SAFETY: `out` holds the digest length, checked above.
    unsafe { CCHmacFinal(ctx, out.as_mut_ptr().cast()) };
    Ok(())
}

const fn aes_key_len(step: &'static str, key: &[u8]) -> Result<(), OsFailure> {
    match key.len() {
        16 | 32 => Ok(()),
        _ => Err(OsFailure { step, code: 0 }),
    }
}

/// An AES-128-GCM or AES-256-GCM key; the one-shot calls keep no state.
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
        // shortcut: copies the plaintext because the SPI does not document
        // in-place use; drop the copy once a native test shows aliasing works.
        let plain = Zeroizing::new(buf.to_vec());
        // SAFETY: every pointer covers its stated length; output and input
        // do not alias.
        let code = unsafe {
            CCCryptorGCMOneshotEncrypt(
                CC_AES,
                self.0.as_ptr().cast(),
                self.0.len(),
                nonce.as_ptr().cast(),
                nonce.len(),
                aad.as_ptr().cast(),
                aad.len(),
                plain.as_ptr().cast(),
                plain.len(),
                buf.as_mut_ptr().cast(),
                tag.as_mut_ptr().cast(),
                BLOCK,
            )
        };
        cc("CCCryptorGCMOneshotEncrypt", code)
    }

    /// Decrypt `buf` in place after checking `tag`. On failure `buf` is
    /// zeroed. The SPI compares the tag inside corecrypto and clears its
    /// output on mismatch (`CommonCryptorGCM.c`).
    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; BLOCK],
    ) -> Result<(), OsFailure> {
        let sealed = buf.to_vec();
        // SAFETY: every pointer covers its stated length; output and input
        // do not alias.
        let code = unsafe {
            CCCryptorGCMOneshotDecrypt(
                CC_AES,
                self.0.as_ptr().cast(),
                self.0.len(),
                nonce.as_ptr().cast(),
                nonce.len(),
                aad.as_ptr().cast(),
                aad.len(),
                sealed.as_ptr().cast(),
                sealed.len(),
                buf.as_mut_ptr().cast(),
                tag.as_ptr().cast(),
                BLOCK,
            )
        };
        let result = cc("CCCryptorGCMOneshotDecrypt", code);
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
        cc("CCCrypt ECB", code)?;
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

/// Key attributes: type, class and size.
fn attributes(rsa: bool, private: bool, bits: i32) -> Result<Cf, OsFailure> {
    // SAFETY: reading Security.framework's constant CFString statics.
    let (key_type, class) = unsafe {
        (
            if rsa { kSecAttrKeyTypeRSA } else { kSecAttrKeyTypeECSECPrimeRandom },
            if private { kSecAttrKeyClassPrivate } else { kSecAttrKeyClassPublic },
        )
    };
    // SAFETY: CFNumberCreate copies the 32-bit value.
    let size =
        unsafe { CFNumberCreate(ptr::null(), kCFNumberSInt32Type, ptr::from_ref(&bits).cast()) };
    let size = Cf::owned("CFNumberCreate", size.cast(), ptr::null_mut())?;
    // SAFETY: reading Security.framework's constant CFString statics.
    let keys: [CFTypeRef; 3] =
        unsafe { [kSecAttrKeyType.cast(), kSecAttrKeyClass.cast(), kSecAttrKeySizeInBits.cast()] };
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

/// A `SecKey` from its external representation (X9.63 for EC, PKCS#1 for
/// RSA).
fn key_from_data(bytes: &[u8], rsa: bool, private: bool, bits: i32) -> Result<Cf, OsFailure> {
    let data = Cf::data(bytes)?;
    let attrs = attributes(rsa, private, bits)?;
    let mut error: CFErrorRef = ptr::null_mut();
    // SAFETY: data and attributes are live; the result is a Create result.
    let key = unsafe { SecKeyCreateWithData(data.0.cast(), attrs.0.cast(), &raw mut error) };
    Cf::owned("SecKeyCreateWithData", key.cast(), error)
}

const fn curve_bits(curve: Curve) -> i32 {
    match curve {
        Curve::P256 => 256,
        Curve::P384 => 384,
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

// The CryptoKit shim (`cryptokit.swift`), linked by build.rs on a macOS
// host. Each call reads and writes exactly 32 bytes at each pointer, keeps
// no pointer past its return and returns 0 on success.
unsafe extern "C" {
    fn charon_x25519_public(scalar: *const u8, share: *mut u8) -> i32;
    fn charon_x25519_agree(scalar: *const u8, peer: *const u8, secret: *mut u8) -> i32;
}

/// An ephemeral ECDH private key.
pub(crate) struct EcdhKey(Ecdh);

enum Ecdh {
    /// A Security.framework key on a NIST curve.
    Nist { key: Mutex<Cf>, curve: Curve },
    /// An X25519 scalar for CryptoKit.
    X25519(Zeroizing<[u8; 32]>),
}

impl EcdhKey {
    /// A fresh key pair and its public share: `04 || X || Y` on a NIST curve,
    /// the RFC 7748 u-coordinate for X25519.
    pub(crate) fn generate(group: Group) -> Result<(Self, Vec<u8>), OsFailure> {
        let curve = match group {
            Group::P256 => Curve::P256,
            Group::P384 => Curve::P384,
            Group::X25519 => {
                let mut scalar = Zeroizing::new([0_u8; 32]);
                fill_random(scalar.as_mut_slice())?;
                let mut share = [0_u8; 32];
                // SAFETY: both buffers hold 32 bytes; CryptoKit clamps the scalar.
                let code = unsafe { charon_x25519_public(scalar.as_ptr(), share.as_mut_ptr()) };
                if code != 0 {
                    return Err(OsFailure { step: "X25519 public key", code });
                }
                return Ok((Self(Ecdh::X25519(scalar)), share.to_vec()));
            }
        };
        let attrs = attributes(false, true, curve_bits(curve))?;
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: the attributes are live; the result is a Create result.
        let key = unsafe { SecKeyCreateRandomKey(attrs.0.cast(), &raw mut error) };
        let key = Cf::owned("SecKeyCreateRandomKey", key.cast(), error)?;
        // SAFETY: `key` is a live private key; the result is a Copy result.
        let public = unsafe { SecKeyCopyPublicKey(key.0.cast_mut().cast()) };
        let public = Cf::owned("SecKeyCopyPublicKey", public.cast(), ptr::null_mut())?;
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: `public` is a live key; the result is a Copy result.
        let data =
            unsafe { SecKeyCopyExternalRepresentation(public.0.cast_mut().cast(), &raw mut error) };
        let point = Cf::owned("SecKeyCopyExternalRepresentation", data.cast(), error)?.bytes();
        check_point(curve, &point)?;
        Ok((Self(Ecdh::Nist { key: Mutex::new(key), curve }), point))
    }

    /// The raw shared secret with `peer`: the x-coordinate, big-endian, on a
    /// NIST curve; the RFC 7748 output for X25519.
    pub(crate) fn agree(self, peer: &[u8]) -> Result<Vec<u8>, OsFailure> {
        let (key, curve) = match self.0 {
            Ecdh::Nist { key, curve } => (key, curve),
            Ecdh::X25519(scalar) => return x25519_agree(&scalar, peer),
        };
        check_point(curve, peer)?;
        let own = key.into_inner().unwrap_or_else(PoisonError::into_inner);
        let peer = key_from_data(peer, false, false, curve_bits(curve))?;
        let params = empty_dictionary()?;
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: both keys and the parameters are live; the result is a Copy
        // result.
        let secret = unsafe {
            SecKeyCopyKeyExchangeResult(
                own.0.cast_mut().cast(),
                kSecKeyAlgorithmECDHKeyExchangeStandard,
                peer.0.cast_mut().cast(),
                params.0.cast(),
                &raw mut error,
            )
        };
        Ok(Cf::owned("SecKeyCopyKeyExchangeResult", secret.cast(), error)?.bytes())
    }
}

/// X25519 through CryptoKit; the caller refuses an all-zero result.
fn x25519_agree(scalar: &[u8; 32], peer: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let mut share: [u8; 32] =
        peer.try_into().map_err(|_| OsFailure { step: "X25519 share length", code: 0 })?;
    // RFC 7748 §5: the receiver masks the top bit of the u-coordinate.
    share[31] &= 0x7f;
    let mut secret = Zeroizing::new([0_u8; 32]);
    // SAFETY: all three buffers hold 32 bytes.
    let code = unsafe { charon_x25519_agree(scalar.as_ptr(), share.as_ptr(), secret.as_mut_ptr()) };
    if code != 0 {
        return Err(OsFailure { step: "X25519 agreement", code });
    }
    Ok(secret.to_vec())
}

#[cfg(test)]
impl EcdhKey {
    /// A fixed key pair, for known-answer tests: scalar `d` and its share.
    pub(crate) fn from_private(group: Group, d: &[u8], point: &[u8]) -> Result<Self, OsFailure> {
        let curve = match group {
            Group::P256 => Curve::P256,
            Group::P384 => Curve::P384,
            Group::X25519 => {
                let scalar =
                    d.try_into().map_err(|_| OsFailure { step: "X25519 scalar", code: 0 })?;
                return Ok(Self(Ecdh::X25519(Zeroizing::new(scalar))));
            }
        };
        let mut bytes = Zeroizing::new(point.to_vec());
        bytes.extend_from_slice(d);
        let key = key_from_data(&bytes, false, true, curve_bits(curve))?;
        Ok(Self(Ecdh::Nist { key: Mutex::new(key), curve }))
    }
}

fn empty_dictionary() -> Result<Cf, OsFailure> {
    // SAFETY: an empty dictionary with the CFType callbacks.
    let dict = unsafe {
        CFDictionaryCreate(
            ptr::null(),
            ptr::null(),
            ptr::null(),
            0,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    Cf::owned("CFDictionaryCreate", dict.cast(), ptr::null_mut())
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

fn sec_algorithm(kind: VerifyKind) -> SecKeyAlgorithm {
    // SAFETY: reading Security.framework's constant algorithm statics.
    unsafe {
        match kind {
            VerifyKind::Ecdsa(_, Digest::Sha256) => kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
            VerifyKind::Ecdsa(_, Digest::Sha384 | Digest::Sha512) => {
                kSecKeyAlgorithmECDSASignatureMessageX962SHA384
            }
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
    }
}

/// Check `signature` over `message` with `public_key` as rustls supplies it
/// (an uncompressed point for ECDSA, a PKCS#1 `RSAPublicKey` for RSA).
pub(crate) fn verify(
    kind: VerifyKind,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), OsFailure> {
    if matches!(kind, VerifyKind::Ecdsa(_, Digest::Sha512)) {
        return Err(OsFailure { step: "ECDSA digest", code: 0 });
    }
    let key = match kind {
        VerifyKind::Ecdsa(curve, _) => {
            check_point(curve, public_key)?;
            key_from_data(public_key, false, false, curve_bits(curve))?
        }
        VerifyKind::RsaPss(_) | VerifyKind::RsaPkcs1(_) => {
            // The size attribute is required by the API but ignored for
            // imported RSA keys; the real size is read back below.
            let key = key_from_data(public_key, true, false, 2048)?;
            if !RSA_BITS.contains(&key_bits(&key)?) {
                return Err(OsFailure { step: "RSA modulus size", code: 0 });
            }
            key
        }
    };
    let message = Cf::data(message)?;
    let signature = Cf::data(signature)?;
    let mut error: CFErrorRef = ptr::null_mut();
    // SAFETY: the key and both data objects are live.
    let ok = unsafe {
        SecKeyVerifySignature(
            key.0.cast_mut().cast(),
            sec_algorithm(kind),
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
pub(crate) struct SignKey(Mutex<Cf>);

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
    /// Import an unencrypted PKCS#8 `PrivateKeyInfo`. An EC key must carry
    /// its public point: Security.framework imports `04 || X || Y || K`.
    pub(crate) fn from_pkcs8(der: &[u8]) -> Result<(Self, KeyFamily), OsFailure> {
        use pkcs8::der::Decode as _;

        let info = pkcs8::PrivateKeyInfoRef::from_der(der).map_err(der_failure("PKCS#8"))?;
        let private = info.private_key.as_bytes();
        let oid = info.algorithm.oid;
        if oid == OID_RSA_ENCRYPTION {
            // The PKCS#8 payload is the PKCS#1 `RSAPrivateKey` Security wants.
            let key = key_from_data(private, true, true, 2048)?;
            return Ok((Self(Mutex::new(key)), KeyFamily::Rsa));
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
        let point = ec.public_key.ok_or(OsFailure { step: "EC public point", code: 0 })?;
        check_point(curve, point)?;
        let mut bytes = Zeroizing::new(point.to_vec());
        bytes.extend_from_slice(ec.private_key);
        let key = key_from_data(&bytes, false, true, curve_bits(curve))?;
        Ok((Self(Mutex::new(key)), KeyFamily::Ecdsa(curve)))
    }

    /// Sign `message`; ECDSA signatures are returned as DER.
    pub(crate) fn sign(&self, kind: SignKind, message: &[u8]) -> Result<Vec<u8>, OsFailure> {
        let algorithm = match kind {
            SignKind::Ecdsa(digest) => sec_algorithm(VerifyKind::Ecdsa(Curve::P256, digest)),
            SignKind::RsaPss(digest) => sec_algorithm(VerifyKind::RsaPss(digest)),
        };
        let message = Cf::data(message)?;
        let key = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: the key and message are live; the result is a Create result.
        let signature = unsafe {
            SecKeyCreateSignature(
                key.0.cast_mut().cast(),
                algorithm,
                message.0.cast(),
                &raw mut error,
            )
        };
        Ok(Cf::owned("SecKeyCreateSignature", signature.cast(), error)?.bytes())
    }
}

/// Fill `buf` from the system random source.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), OsFailure> {
    // SAFETY: Security writes `buf.len()` bytes.
    let code = unsafe { SecRandomCopyBytes(kSecRandomDefault, buf.len(), buf.as_mut_ptr().cast()) };
    if code == 0 { Ok(()) } else { Err(OsFailure { step: "SecRandomCopyBytes", code }) }
}
