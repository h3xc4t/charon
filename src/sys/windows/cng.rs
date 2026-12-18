//! CNG primitives for the QUIC rustls provider (`quic` feature).
//!
//! FFI only: [`crate::quic::provider`] assembles the provider from these
//! calls. Algorithm handles are CNG's documented pseudo-handles
//! (`BCRYPT_*_ALG_HANDLE`, Windows 10 and later), which need no opening or
//! closing. Microsoft documents no concurrency guarantee for one key or
//! hash handle, so every handle that outlives a call sits behind a
//! [`Mutex`] and only [`Send`] is claimed for it.

use core::ffi::c_void;
use core::ptr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::NTSTATUS;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_AES_ECB_ALG_HANDLE, BCRYPT_AES_GCM_ALG_HANDLE, BCRYPT_ALG_HANDLE,
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
    BCRYPT_ECC_CURVE_25519, BCRYPT_ECC_CURVE_NAME, BCRYPT_ECCKEY_BLOB, BCRYPT_ECCPUBLIC_BLOB,
    BCRYPT_ECDH_ALGORITHM, BCRYPT_ECDH_P256_ALG_HANDLE, BCRYPT_ECDH_P384_ALG_HANDLE,
    BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC, BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_ECDH_PUBLIC_P384_MAGIC,
    BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_P384_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
    BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_FLAGS, BCRYPT_HASH_HANDLE,
    BCRYPT_HMAC_SHA256_ALG_HANDLE, BCRYPT_HMAC_SHA384_ALG_HANDLE, BCRYPT_HMAC_SHA512_ALG_HANDLE,
    BCRYPT_KDF_RAW_SECRET, BCRYPT_KEY_HANDLE, BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS,
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO, BCRYPT_RSA_ALG_HANDLE, BCRYPT_RSAKEY_BLOB,
    BCRYPT_RSAPUBLIC_BLOB, BCRYPT_SECRET_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCRYPT_SHA256_ALGORITHM,
    BCRYPT_SHA384_ALG_HANDLE, BCRYPT_SHA384_ALGORITHM, BCRYPT_SHA512_ALG_HANDLE,
    BCRYPT_SHA512_ALGORITHM, BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptCloseAlgorithmProvider,
    BCryptCreateHash, BCryptDecrypt, BCryptDeriveKey, BCryptDestroyHash, BCryptDestroyKey,
    BCryptDestroySecret, BCryptDuplicateHash, BCryptEncrypt, BCryptExportKey,
    BCryptFinalizeKeyPair, BCryptFinishHash, BCryptGenRandom, BCryptGenerateKeyPair,
    BCryptGenerateSymmetricKey, BCryptHash, BCryptHashData, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCryptSecretAgreement, BCryptSetProperty, BCryptVerifySignature,
    CERT_ECC_SIGNATURE, CNG_RSA_PUBLIC_KEY_BLOB, CRYPT_INTEGER_BLOB, CryptDecodeObjectEx,
    CryptEncodeObjectEx, MS_KEY_STORAGE_PROVIDER, NCRYPT_ALGORITHM_GROUP_PROPERTY,
    NCRYPT_KEY_HANDLE, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PSS_FLAG, NCRYPT_PKCS8_PRIVATE_KEY_BLOB,
    NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG, NCryptFreeObject, NCryptGetProperty, NCryptImportKey,
    NCryptOpenStorageProvider, NCryptSignHash, X509_ASN_ENCODING, X509_ECC_SIGNATURE,
};

use crate::num::usize_from;
use crate::quic::provider::{Curve, Digest, Group, OsFailure, SignKind, VerifyKind, copy, zeroed};

/// Largest input one CNG call takes; longer input is fed in chunks.
const CHUNK: usize = 1 << 30;
/// AES block and GCM tag bytes.
const BLOCK: usize = 16;

/// A CNG handle that is not bound to the thread that made it.
struct Handle<T>(T);

// SAFETY: CNG key, hash and secret handles name process-wide objects with
// no thread affinity; every shared use goes through a `Mutex`.
unsafe impl<T> Send for Handle<T> {}

fn locked<T>(handle: &Mutex<Handle<T>>) -> MutexGuard<'_, Handle<T>> {
    // A panic while locked leaves no partial CNG state behind.
    handle.lock().unwrap_or_else(PoisonError::into_inner)
}

const fn status(step: &'static str, code: NTSTATUS) -> Result<(), OsFailure> {
    if code >= 0 { Ok(()) } else { Err(OsFailure { step, code }) }
}

const fn hresult(step: &'static str, code: i32) -> Result<(), OsFailure> {
    status(step, code)
}

fn len32(step: &'static str, len: usize) -> Result<u32, OsFailure> {
    u32::try_from(len).map_err(|_| OsFailure { step, code: 0 })
}

const fn hash_alg(digest: Digest) -> BCRYPT_ALG_HANDLE {
    match digest {
        Digest::Sha256 => BCRYPT_SHA256_ALG_HANDLE,
        Digest::Sha384 => BCRYPT_SHA384_ALG_HANDLE,
        Digest::Sha512 => BCRYPT_SHA512_ALG_HANDLE,
    }
}

const fn hmac_alg(digest: Digest) -> BCRYPT_ALG_HANDLE {
    match digest {
        Digest::Sha256 => BCRYPT_HMAC_SHA256_ALG_HANDLE,
        Digest::Sha384 => BCRYPT_HMAC_SHA384_ALG_HANDLE,
        Digest::Sha512 => BCRYPT_HMAC_SHA512_ALG_HANDLE,
    }
}

/// An incremental SHA-2 or HMAC computation.
pub(crate) struct HashState(Mutex<Handle<BCRYPT_HASH_HANDLE>>);

impl HashState {
    fn create(alg: BCRYPT_ALG_HANDLE, secret: &[u8]) -> Result<Self, OsFailure> {
        let len = len32("BCryptCreateHash", secret.len())?;
        // A plain hash refuses any secret pointer, even with length 0.
        let secret_ptr = if secret.is_empty() { ptr::null() } else { secret.as_ptr() };
        let mut hash: BCRYPT_HASH_HANDLE = ptr::null_mut();
        // SAFETY: CNG allocates the hash object itself (null buffer, size 0)
        // and copies the secret before returning.
        let code =
            unsafe { BCryptCreateHash(alg, &raw mut hash, ptr::null_mut(), 0, secret_ptr, len, 0) };
        status("BCryptCreateHash", code)?;
        Ok(Self(Mutex::new(Handle(hash))))
    }

    /// Start a hash of `digest`.
    pub(crate) fn new(digest: Digest) -> Result<Self, OsFailure> {
        Self::create(hash_alg(digest), &[])
    }

    /// Start an HMAC keyed with `key`.
    pub(crate) fn hmac(digest: Digest, key: &[u8]) -> Result<Self, OsFailure> {
        Self::create(hmac_alg(digest), key)
    }

    pub(crate) fn update(&mut self, data: &[u8]) -> Result<(), OsFailure> {
        let handle = self.0.get_mut().unwrap_or_else(PoisonError::into_inner).0;
        for chunk in data.chunks(CHUNK) {
            let len = len32("BCryptHashData", chunk.len())?;
            // SAFETY: the handle is live and owned; CNG only reads the input.
            let code = unsafe { BCryptHashData(handle, chunk.as_ptr(), len, 0) };
            status("BCryptHashData", code)?;
        }
        Ok(())
    }

    /// An independent copy of the state so far.
    pub(crate) fn fork(&self) -> Result<Self, OsFailure> {
        let guard = locked(&self.0);
        let mut copy: BCRYPT_HASH_HANDLE = ptr::null_mut();
        // SAFETY: the source handle is live and locked; CNG allocates the
        // copy's object itself.
        let code = unsafe { BCryptDuplicateHash(guard.0, &raw mut copy, ptr::null_mut(), 0, 0) };
        status("BCryptDuplicateHash", code)?;
        Ok(Self(Mutex::new(Handle(copy))))
    }

    /// Write the digest into `out`, which must be the digest's length.
    pub(crate) fn finish(self, out: &mut [u8]) -> Result<(), OsFailure> {
        let len = len32("BCryptFinishHash", out.len())?;
        let handle = locked(&self.0).0;
        // SAFETY: the handle is live and owned; `out` is writable for `len`.
        let code = unsafe { BCryptFinishHash(handle, out.as_mut_ptr(), len, 0) };
        status("BCryptFinishHash", code)
    }
}

impl Drop for HashState {
    fn drop(&mut self) {
        let handle = self.0.get_mut().unwrap_or_else(PoisonError::into_inner).0;
        // SAFETY: the handle is owned and destroyed once.
        let _status = unsafe { BCryptDestroyHash(handle) };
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
    if let [part] = parts {
        let key_len = len32("BCryptHash", key.len())?;
        let data_len = len32("BCryptHash", part.len())?;
        let out_len = len32("BCryptHash", out.len())?;
        // SAFETY: CNG reads `key` and `part` and writes `out_len` bytes.
        let code = unsafe {
            BCryptHash(
                hmac_alg(digest),
                key.as_ptr(),
                key_len,
                part.as_ptr(),
                data_len,
                out.as_mut_ptr(),
                out_len,
            )
        };
        return status("BCryptHash", code);
    }
    let mut state = HashState::hmac(digest, key)?;
    for part in parts {
        state.update(part)?;
    }
    state.finish(out)
}

/// A symmetric CNG key.
struct SymmetricKey(Mutex<Handle<BCRYPT_KEY_HANDLE>>);

impl SymmetricKey {
    fn new(alg: BCRYPT_ALG_HANDLE, key: &[u8]) -> Result<Self, OsFailure> {
        let len = len32("BCryptGenerateSymmetricKey", key.len())?;
        let mut handle: BCRYPT_KEY_HANDLE = ptr::null_mut();
        // SAFETY: CNG allocates the key object and copies the key bytes.
        let code = unsafe {
            BCryptGenerateSymmetricKey(
                alg,
                &raw mut handle,
                ptr::null_mut(),
                0,
                key.as_ptr(),
                len,
                0,
            )
        };
        status("BCryptGenerateSymmetricKey", code)?;
        Ok(Self(Mutex::new(Handle(handle))))
    }
}

impl Drop for SymmetricKey {
    fn drop(&mut self) {
        let handle = self.0.get_mut().unwrap_or_else(PoisonError::into_inner).0;
        // SAFETY: the handle is owned and destroyed once.
        let _status = unsafe { BCryptDestroyKey(handle) };
    }
}

fn gcm_info(
    nonce: &[u8; 12],
    aad: &[u8],
    tag: *mut u8,
) -> Result<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO, OsFailure> {
    Ok(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: len32("GCM info", size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>())?,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        // CNG only reads the nonce and the authenticated data.
        pbNonce: nonce.as_ptr().cast_mut(),
        cbNonce: 12,
        pbAuthData: aad.as_ptr().cast_mut(),
        cbAuthData: len32("GCM aad", aad.len())?,
        pbTag: tag,
        cbTag: len32("GCM tag", BLOCK)?,
        pbMacContext: ptr::null_mut(),
        cbMacContext: 0,
        cbAAD: 0,
        cbData: 0,
        dwFlags: 0,
    })
}

/// An AES-128-GCM or AES-256-GCM key.
pub(crate) struct GcmKey(SymmetricKey);

impl GcmKey {
    pub(crate) fn new(key: &[u8]) -> Result<Self, OsFailure> {
        SymmetricKey::new(BCRYPT_AES_GCM_ALG_HANDLE, key).map(Self)
    }

    /// Encrypt `buf` in place and write the tag.
    pub(crate) fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; BLOCK],
    ) -> Result<(), OsFailure> {
        let info = gcm_info(nonce, aad, tag.as_mut_ptr())?;
        let len = len32("BCryptEncrypt", buf.len())?;
        let mut written = 0_u32;
        let guard = locked(&self.0.0);
        // SAFETY: the key is live and locked; CNG encrypts `len` bytes in
        // place (input and output may alias) and writes the 16-byte tag
        // through `info`, which outlives the call.
        let code = unsafe {
            BCryptEncrypt(
                guard.0,
                buf.as_ptr(),
                len,
                ptr::from_ref(&info).cast::<c_void>(),
                ptr::null_mut(),
                0,
                buf.as_mut_ptr(),
                len,
                &raw mut written,
                0,
            )
        };
        status("BCryptEncrypt", code)
    }

    /// Decrypt `buf` in place after checking `tag`. On failure `buf` is
    /// zeroed.
    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; BLOCK],
    ) -> Result<(), OsFailure> {
        // CNG only reads the tag when decrypting.
        let info = gcm_info(nonce, aad, tag.as_ptr().cast_mut())?;
        let len = len32("BCryptDecrypt", buf.len())?;
        let mut written = 0_u32;
        let guard = locked(&self.0.0);
        // SAFETY: as in `seal`; CNG checks the tag before releasing output.
        let code = unsafe {
            BCryptDecrypt(
                guard.0,
                buf.as_ptr(),
                len,
                ptr::from_ref(&info).cast::<c_void>(),
                ptr::null_mut(),
                0,
                buf.as_mut_ptr(),
                len,
                &raw mut written,
                0,
            )
        };
        drop(guard);
        let result = status("BCryptDecrypt", code);
        if result.is_err() {
            buf.fill(0);
        }
        result
    }
}

/// An AES key for single-block ECB encryption (QUIC header protection).
pub(crate) struct BlockKey(SymmetricKey);

impl BlockKey {
    pub(crate) fn new(key: &[u8]) -> Result<Self, OsFailure> {
        SymmetricKey::new(BCRYPT_AES_ECB_ALG_HANDLE, key).map(Self)
    }

    pub(crate) fn encrypt(&self, block: &[u8; BLOCK]) -> Result<[u8; BLOCK], OsFailure> {
        let mut out = [0_u8; BLOCK];
        let mut written = 0_u32;
        let guard = locked(&self.0.0);
        // SAFETY: the key is live and locked; ECB takes no IV and carries no
        // state between calls; one block in, one block out.
        let code = unsafe {
            BCryptEncrypt(
                guard.0,
                block.as_ptr(),
                16,
                ptr::null(),
                ptr::null_mut(),
                0,
                out.as_mut_ptr(),
                16,
                &raw mut written,
                0,
            )
        };
        status("BCryptEncrypt ECB", code)?;
        Ok(out)
    }
}

/// An asymmetric CNG key, destroyed on drop.
struct KeyPair(Handle<BCRYPT_KEY_HANDLE>);

impl Drop for KeyPair {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and destroyed once.
        let _status = unsafe { BCryptDestroyKey(self.0.0) };
    }
}

impl KeyPair {
    fn import(alg: BCRYPT_ALG_HANDLE, kind: *const u16, blob: &[u8]) -> Result<Self, OsFailure> {
        let len = len32("BCryptImportKeyPair", blob.len())?;
        let mut handle: BCRYPT_KEY_HANDLE = ptr::null_mut();
        // SAFETY: CNG parses and copies the blob, which it validates.
        let code = unsafe {
            BCryptImportKeyPair(alg, ptr::null_mut(), kind, &raw mut handle, blob.as_ptr(), len, 0)
        };
        status("BCryptImportKeyPair", code)?;
        Ok(Self(Handle(handle)))
    }
}

const fn field_len(curve: Curve) -> usize {
    match curve {
        Curve::P256 => 32,
        Curve::P384 => 48,
    }
}

/// `X || Y` bytes of a public point.
const fn xy_len(curve: Curve) -> usize {
    match curve {
        Curve::P256 => 64,
        Curve::P384 => 96,
    }
}

const _: () = assert!(size_of::<BCRYPT_ECCKEY_BLOB>() == 8);

/// A `BCRYPT_ECCPUBLIC_BLOB`: the 8-byte `BCRYPT_ECCKEY_BLOB` header, then
/// `X || Y` (and `d` for a private blob).
fn ecc_blob(magic: u32, field: usize, xy: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let header = BCRYPT_ECCKEY_BLOB { dwMagic: magic, cbKey: len32("EC point", field)? };
    let mut blob = crate::fallible::vec(size_of::<BCRYPT_ECCKEY_BLOB>().saturating_add(xy.len()))
        .map_err(|_| OsFailure::OUT_OF_MEMORY)?;
    blob.extend_from_slice(&header.dwMagic.to_ne_bytes());
    blob.extend_from_slice(&header.cbKey.to_ne_bytes());
    blob.extend_from_slice(xy);
    Ok(blob)
}

/// `X || Y` from an uncompressed SEC1 point `04 || X || Y`.
const fn sec1_xy(curve: Curve, point: &[u8]) -> Result<&[u8], OsFailure> {
    let Some((&0x04, xy)) = point.split_first() else {
        return Err(OsFailure { step: "EC point form", code: 0 });
    };
    if xy.len() != xy_len(curve) {
        return Err(OsFailure { step: "EC point length", code: 0 });
    }
    Ok(xy)
}

/// A `BCRYPT_ECCPUBLIC_BLOB` from an uncompressed SEC1 point `04 || X || Y`.
fn ecc_public_blob(curve: Curve, magic: u32, point: &[u8]) -> Result<Vec<u8>, OsFailure> {
    ecc_blob(magic, field_len(curve), sec1_xy(curve, point)?)
}

/// An algorithm CNG has no pseudo-handle for, closed on drop.
struct AlgProvider(Handle<BCRYPT_ALG_HANDLE>);

impl Drop for AlgProvider {
    fn drop(&mut self) {
        // SAFETY: the handle is owned, closed once, after every key made from it.
        let _status = unsafe { BCryptCloseAlgorithmProvider(self.0.0, 0) };
    }
}

impl AlgProvider {
    /// ECDH over Curve25519, set by curve name (no pseudo-handle exists).
    fn x25519() -> Result<Self, OsFailure> {
        /// `"curve25519"` and its NUL, in UTF-16 bytes.
        const NAME_BYTES: u32 = 22;
        let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
        // SAFETY: CNG writes the opened handle; the name is a static string.
        let code = unsafe {
            BCryptOpenAlgorithmProvider(&raw mut alg, BCRYPT_ECDH_ALGORITHM, ptr::null(), 0)
        };
        status("BCryptOpenAlgorithmProvider", code)?;
        let alg = Self(Handle(alg));
        // SAFETY: the handle is open; the value is the static NUL-terminated
        // curve name of `NAME_BYTES` bytes.
        let code = unsafe {
            BCryptSetProperty(
                alg.0.0,
                BCRYPT_ECC_CURVE_NAME,
                BCRYPT_ECC_CURVE_25519.cast(),
                NAME_BYTES,
                0,
            )
        };
        status("BCryptSetProperty ECCCurveName", code)?;
        Ok(alg)
    }
}

/// The algorithm handle for `group`, and the provider that owns it when it is
/// not a pseudo-handle.
fn ecdh_alg(group: Group) -> Result<(BCRYPT_ALG_HANDLE, Option<AlgProvider>), OsFailure> {
    Ok(match group {
        Group::P256 => (BCRYPT_ECDH_P256_ALG_HANDLE, None),
        Group::P384 => (BCRYPT_ECDH_P384_ALG_HANDLE, None),
        Group::X25519 => {
            let owner = AlgProvider::x25519()?;
            (owner.0.0, Some(owner))
        }
    })
}

/// Key size in bits, coordinate bytes and public blob magic of `group`.
const fn ecdh_params(group: Group) -> (u32, usize, u32) {
    match group {
        Group::P256 => (256, 32, BCRYPT_ECDH_PUBLIC_P256_MAGIC),
        Group::P384 => (384, 48, BCRYPT_ECDH_PUBLIC_P384_MAGIC),
        Group::X25519 => (255, 32, BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC),
    }
}

/// CNG's `X || Y` for a TLS key share: SEC1 `04 || X || Y` for the NIST
/// curves; for X25519 the RFC 7748 little-endian u-coordinate, which CNG
/// also holds little-endian, as X with a zero Y. CNG refuses an X with the
/// top bit set, which RFC 7748 §5 has receivers mask.
fn share_xy(group: Group, share: &[u8]) -> Result<Vec<u8>, OsFailure> {
    match group {
        Group::P256 => copy(sec1_xy(Curve::P256, share)?),
        Group::P384 => copy(sec1_xy(Curve::P384, share)?),
        Group::X25519 => {
            if share.len() != 32 {
                return Err(OsFailure { step: "X25519 key length", code: 0 });
            }
            let mut xy = copy(share)?;
            if let Some(top) = xy.last_mut() {
                *top &= 0x7f;
            }
            xy.resize(64, 0);
            Ok(xy)
        }
    }
}

/// The TLS key share for CNG's exported `X || Y`; the inverse of
/// [`share_xy`].
fn xy_share(group: Group, xy: &[u8]) -> Result<Vec<u8>, OsFailure> {
    match group {
        Group::P256 | Group::P384 => {
            let mut share = crate::fallible::vec(xy.len().saturating_add(1))
                .map_err(|_| OsFailure::OUT_OF_MEMORY)?;
            share.push(0x04);
            share.extend_from_slice(xy);
            Ok(share)
        }
        Group::X25519 => copy(xy.get(..32).unwrap_or_default()),
    }
}

/// Owned together so the key is destroyed before its algorithm provider.
struct EcdhState {
    key: KeyPair,
    alg: Option<AlgProvider>,
}

/// An ephemeral ECDH or X25519 private key.
pub(crate) struct EcdhKey {
    state: Mutex<EcdhState>,
    group: Group,
}

impl EcdhKey {
    /// A fresh key pair and its TLS key share.
    pub(crate) fn generate(group: Group) -> Result<(Self, Vec<u8>), OsFailure> {
        let (alg, owner) = ecdh_alg(group)?;
        let (bits, field, _magic) = ecdh_params(group);
        let mut handle: BCRYPT_KEY_HANDLE = ptr::null_mut();
        // SAFETY: CNG allocates the key; it is finalized before any use.
        let code = unsafe { BCryptGenerateKeyPair(alg, &raw mut handle, bits, 0) };
        status("BCryptGenerateKeyPair", code)?;
        let key = KeyPair(Handle(handle));
        // SAFETY: the key is live and not yet finalized.
        let code = unsafe { BCryptFinalizeKeyPair(key.0.0, 0) };
        status("BCryptFinalizeKeyPair", code)?;

        let header = size_of::<BCRYPT_ECCKEY_BLOB>();
        let mut blob = zeroed(header.saturating_add(field.saturating_mul(2)))?;
        let len = len32("BCryptExportKey", blob.len())?;
        let mut written = 0_u32;
        // SAFETY: the key is live; CNG writes at most `len` bytes.
        let code = unsafe {
            BCryptExportKey(
                key.0.0,
                ptr::null_mut(),
                BCRYPT_ECCPUBLIC_BLOB,
                blob.as_mut_ptr(),
                len,
                &raw mut written,
                0,
            )
        };
        status("BCryptExportKey", code)?;
        if usize_from(written) != blob.len() {
            return Err(OsFailure { step: "BCryptExportKey length", code: 0 });
        }
        let share = xy_share(group, blob.get(header..).unwrap_or_default())?;
        Ok((Self { state: Mutex::new(EcdhState { key, alg: owner }), group }, share))
    }

    /// The raw shared secret with the peer's key share: the big-endian
    /// x-coordinate for the NIST curves, the RFC 7748 output for X25519.
    pub(crate) fn agree(self, peer: &[u8]) -> Result<Vec<u8>, OsFailure> {
        let (_bits, field, magic) = ecdh_params(self.group);
        let own = self.state.into_inner().unwrap_or_else(PoisonError::into_inner);
        let alg = own.alg.as_ref().map_or_else(|| ecdh_pseudo(self.group), |owner| owner.0.0);
        let blob = ecc_blob(magic, field, &share_xy(self.group, peer)?)?;
        let peer = KeyPair::import(alg, BCRYPT_ECCPUBLIC_BLOB, &blob)?;
        let mut secret: BCRYPT_SECRET_HANDLE = ptr::null_mut();
        // SAFETY: both keys are live; CNG allocates the secret.
        let code = unsafe { BCryptSecretAgreement(own.key.0.0, peer.0.0, &raw mut secret, 0) };
        status("BCryptSecretAgreement", code)?;
        let secret = SecretHandle(secret);
        let mut out = zeroed(field)?;
        let len = len32("BCryptDeriveKey", out.len())?;
        let mut written = 0_u32;
        // SAFETY: the secret is live; CNG writes at most `len` bytes.
        let code = unsafe {
            BCryptDeriveKey(
                secret.0,
                BCRYPT_KDF_RAW_SECRET,
                ptr::null(),
                out.as_mut_ptr(),
                len,
                &raw mut written,
                0,
            )
        };
        status("BCryptDeriveKey", code)?;
        if usize_from(written) != out.len() {
            return Err(OsFailure { step: "BCryptDeriveKey length", code: 0 });
        }
        // BCRYPT_KDF_RAW_SECRET is reversed (BCryptDeriveKey remarks): the
        // NIST x-coordinate comes little-endian, and X25519's output,
        // little-endian on the wire, comes big-endian.
        out.reverse();
        Ok(out)
    }
}

/// The pseudo-handle of a NIST group; X25519 has none and never reaches it.
const fn ecdh_pseudo(group: Group) -> BCRYPT_ALG_HANDLE {
    match group {
        Group::P384 => BCRYPT_ECDH_P384_ALG_HANDLE,
        Group::P256 | Group::X25519 => BCRYPT_ECDH_P256_ALG_HANDLE,
    }
}

#[cfg(test)]
impl EcdhKey {
    /// A fixed key pair, for known-answer tests: big-endian scalar `d` (for
    /// X25519 the RFC 7748 little-endian scalar, which CNG takes only
    /// clamped) and its key share.
    pub(crate) fn from_private(group: Group, d: &[u8], share: &[u8]) -> Result<Self, OsFailure> {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_ECCPRIVATE_BLOB, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC,
            BCRYPT_ECDH_PRIVATE_P256_MAGIC, BCRYPT_ECDH_PRIVATE_P384_MAGIC,
        };
        let (alg, owner) = ecdh_alg(group)?;
        let (_bits, field, _public) = ecdh_params(group);
        let (magic, d) = match group {
            Group::P256 => (BCRYPT_ECDH_PRIVATE_P256_MAGIC, copy(d)?),
            Group::P384 => (BCRYPT_ECDH_PRIVATE_P384_MAGIC, copy(d)?),
            Group::X25519 => {
                let mut d = copy(d)?;
                if let [low, .., high] = d.as_mut_slice() {
                    *low &= 0xf8;
                    *high = (*high & 0x7f) | 0x40;
                }
                (BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, d)
            }
        };
        let mut blob = ecc_blob(magic, field, &share_xy(group, share)?)?;
        blob.extend_from_slice(&d);
        let key = KeyPair::import(alg, BCRYPT_ECCPRIVATE_BLOB, &blob)?;
        Ok(Self { state: Mutex::new(EcdhState { key, alg: owner }), group })
    }
}

struct SecretHandle(BCRYPT_SECRET_HANDLE);

impl Drop for SecretHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and destroyed once.
        let _status = unsafe { BCryptDestroySecret(self.0) };
    }
}

const fn digest_len(digest: Digest) -> usize {
    match digest {
        Digest::Sha256 => 32,
        Digest::Sha384 => 48,
        Digest::Sha512 => 64,
    }
}

const fn digest_name(digest: Digest) -> *const u16 {
    match digest {
        Digest::Sha256 => BCRYPT_SHA256_ALGORITHM,
        Digest::Sha384 => BCRYPT_SHA384_ALGORITHM,
        Digest::Sha512 => BCRYPT_SHA512_ALGORITHM,
    }
}

/// Smallest RSA modulus accepted for verification, in bits.
const MIN_RSA_BITS: u32 = 2048;
/// Largest RSA modulus accepted for verification, in bits.
const MAX_RSA_BITS: u32 = 8192;

/// A crypt32 decode result. Pointers inside the decoded structure point into
/// `words`, so it stays alive while they are read.
struct Decoded {
    /// u64 elements keep the decoded structure's pointers aligned.
    words: Vec<u64>,
    /// Bytes crypt32 wrote, at most `words.len() * 8`.
    len: usize,
}

impl Decoded {
    const fn bytes(&self) -> &[u8] {
        // SAFETY: `words` owns `words.len() * 8 >= len` initialised bytes.
        unsafe { core::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
    }

    /// The bytes a decoded blob points at, refused unless they lie inside
    /// this buffer.
    fn blob(&self, blob: &CRYPT_INTEGER_BLOB) -> Result<&[u8], OsFailure> {
        const OUTSIDE: OsFailure = OsFailure { step: "crypt32 blob bounds", code: 0 };
        let len = usize_from(blob.cbData);
        if len == 0 {
            return Ok(&[]);
        }
        let start = blob.pbData.addr().checked_sub(self.words.as_ptr().addr()).ok_or(OUTSIDE)?;
        let end = start.checked_add(len).ok_or(OUTSIDE)?;
        self.bytes().get(start..end).ok_or(OUTSIDE)
    }
}

/// Decode with crypt32 into a buffer sized by a first call.
fn decode(kind: *const u8, der: &[u8]) -> Result<Decoded, OsFailure> {
    let len = len32("CryptDecodeObjectEx", der.len())?;
    let mut size = 0_u32;
    // SAFETY: a null output asks only for the size.
    let ok = unsafe {
        CryptDecodeObjectEx(
            X509_ASN_ENCODING,
            kind,
            der.as_ptr(),
            len,
            0,
            ptr::null(),
            ptr::null_mut(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(OsFailure { step: "CryptDecodeObjectEx size", code: 0 });
    }
    let words = usize_from(size).div_ceil(8);
    let mut out = crate::fallible::vec(words).map_err(|_| OsFailure::OUT_OF_MEMORY)?;
    out.resize(words, 0_u64);
    // SAFETY: `out` holds at least `size` bytes, aligned for the structure.
    let ok = unsafe {
        CryptDecodeObjectEx(
            X509_ASN_ENCODING,
            kind,
            der.as_ptr(),
            len,
            0,
            ptr::null(),
            out.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(OsFailure { step: "CryptDecodeObjectEx", code: 0 });
    }
    let len = usize_from(size).min(out.len().saturating_mul(8));
    Ok(Decoded { words: out, len })
}

/// Copy a little-endian crypt32 integer into a big-endian field of `field`
/// bytes, refusing a value that does not fit.
fn be_field(le: &[u8], field: usize, out: &mut Vec<u8>) -> Result<(), OsFailure> {
    let trimmed = match le.iter().rposition(|&b| b != 0) {
        Some(top) => le.get(..=top).unwrap_or_default(),
        None => &[],
    };
    if trimmed.len() > field {
        return Err(OsFailure { step: "ECDSA integer length", code: 0 });
    }
    let mut be = zeroed(field)?;
    for (slot, byte) in be.iter_mut().rev().zip(trimmed) {
        *slot = *byte;
    }
    out.extend_from_slice(&be);
    Ok(())
}

/// A DER ECDSA signature as CNG's fixed-width `r || s`.
fn ecdsa_raw(curve: Curve, der: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let decoded = decode(X509_ECC_SIGNATURE, der)?;
    if decoded.len < size_of::<CERT_ECC_SIGNATURE>() {
        return Err(OsFailure { step: "X509_ECC_SIGNATURE size", code: 0 });
    }
    // SAFETY: crypt32 wrote a CERT_ECC_SIGNATURE at the start of the buffer;
    // the read is unaligned-safe.
    let sig = unsafe { ptr::read_unaligned(decoded.words.as_ptr().cast::<CERT_ECC_SIGNATURE>()) };
    let field = field_len(curve);
    let mut raw = crate::fallible::vec(xy_len(curve)).map_err(|_| OsFailure::OUT_OF_MEMORY)?;
    be_field(decoded.blob(&sig.r)?, field, &mut raw)?;
    be_field(decoded.blob(&sig.s)?, field, &mut raw)?;
    Ok(raw)
}

/// CNG's fixed-width ECDSA `r || s` as DER.
fn ecdsa_der(raw: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let (r, s) = raw.split_at(raw.len() / 2);
    // crypt32 integers are little-endian.
    let mut r_le = copy(r)?;
    r_le.reverse();
    let mut s_le = copy(s)?;
    s_le.reverse();
    let sig = CERT_ECC_SIGNATURE {
        r: CRYPT_INTEGER_BLOB { cbData: len32("ECDSA r", r_le.len())?, pbData: r_le.as_mut_ptr() },
        s: CRYPT_INTEGER_BLOB { cbData: len32("ECDSA s", s_le.len())?, pbData: s_le.as_mut_ptr() },
    };
    let mut size = 0_u32;
    // SAFETY: a null output asks only for the size; `sig` borrows live buffers.
    let ok = unsafe {
        CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            X509_ECC_SIGNATURE,
            ptr::from_ref(&sig).cast::<c_void>(),
            0,
            ptr::null(),
            ptr::null_mut(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(OsFailure { step: "CryptEncodeObjectEx size", code: 0 });
    }
    let mut der = zeroed(usize_from(size))?;
    // SAFETY: `der` holds `size` bytes.
    let ok = unsafe {
        CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            X509_ECC_SIGNATURE,
            ptr::from_ref(&sig).cast::<c_void>(),
            0,
            ptr::null(),
            der.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(OsFailure { step: "CryptEncodeObjectEx", code: 0 });
    }
    der.truncate(usize_from(size));
    Ok(der)
}

/// Check `signature` over `message` with `public_key` as rustls supplies it
/// (an uncompressed point for ECDSA, a PKCS#1 `RSAPublicKey` for RSA).
pub(crate) fn verify(
    kind: VerifyKind,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), OsFailure> {
    let (digest, key, raw, padding, flags): (Digest, KeyPair, Vec<u8>, Padding, BCRYPT_FLAGS) =
        match kind {
            VerifyKind::Ecdsa(curve, digest) => {
                let (alg, magic) = match curve {
                    Curve::P256 => (BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC),
                    Curve::P384 => (BCRYPT_ECDSA_P384_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P384_MAGIC),
                };
                let blob = ecc_public_blob(curve, magic, public_key)?;
                let key = KeyPair::import(alg, BCRYPT_ECCPUBLIC_BLOB, &blob)?;
                (digest, key, ecdsa_raw(curve, signature)?, Padding::None, 0)
            }
            VerifyKind::RsaPss(digest) => {
                let key = rsa_public(public_key)?;
                let pss = BCRYPT_PSS_PADDING_INFO {
                    pszAlgId: digest_name(digest),
                    cbSalt: len32("PSS salt", digest_len(digest))?,
                };
                (digest, key, copy(signature)?, Padding::Pss(pss), BCRYPT_PAD_PSS)
            }
            VerifyKind::RsaPkcs1(digest) => {
                let key = rsa_public(public_key)?;
                let pkcs1 = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: digest_name(digest) };
                (digest, key, copy(signature)?, Padding::Pkcs1(pkcs1), BCRYPT_PAD_PKCS1)
            }
        };
    let mut hash = [0_u8; 64];
    let hash = hash.get_mut(..digest_len(digest)).unwrap_or_default();
    self::digest(digest, message, hash)?;
    let hash_len = len32("BCryptVerifySignature", hash.len())?;
    let sig_len = len32("BCryptVerifySignature", raw.len())?;
    // SAFETY: the key is live; CNG reads the padding info, hash and signature.
    let code = unsafe {
        BCryptVerifySignature(
            key.0.0,
            padding.as_ptr(),
            hash.as_ptr(),
            hash_len,
            raw.as_ptr(),
            sig_len,
            flags,
        )
    };
    status("BCryptVerifySignature", code)
}

/// Padding information for a signature call, kept alive across it.
enum Padding {
    None,
    Pss(BCRYPT_PSS_PADDING_INFO),
    Pkcs1(BCRYPT_PKCS1_PADDING_INFO),
}

impl Padding {
    const fn as_ptr(&self) -> *const c_void {
        match self {
            Self::None => ptr::null(),
            Self::Pss(info) => ptr::from_ref(info).cast(),
            Self::Pkcs1(info) => ptr::from_ref(info).cast(),
        }
    }
}

fn rsa_public(der: &[u8]) -> Result<KeyPair, OsFailure> {
    let blob = decode(CNG_RSA_PUBLIC_KEY_BLOB, der)?;
    let blob = blob.bytes();
    if blob.len() < size_of::<BCRYPT_RSAKEY_BLOB>() {
        return Err(OsFailure { step: "CNG_RSA_PUBLIC_KEY_BLOB size", code: 0 });
    }
    // SAFETY: crypt32 wrote a BCRYPT_RSAKEY_BLOB header at the start.
    let header = unsafe { ptr::read_unaligned(blob.as_ptr().cast::<BCRYPT_RSAKEY_BLOB>()) };
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&header.BitLength) {
        return Err(OsFailure { step: "RSA modulus size", code: 0 });
    }
    KeyPair::import(BCRYPT_RSA_ALG_HANDLE, BCRYPT_RSAPUBLIC_BLOB, blob)
}

/// An imported private signing key.
pub(crate) struct SignKey(Mutex<Handle<NCRYPT_KEY_HANDLE>>);

impl Drop for SignKey {
    fn drop(&mut self) {
        let handle = self.0.get_mut().unwrap_or_else(PoisonError::into_inner).0;
        // SAFETY: the handle is owned and freed once.
        let _status = unsafe { NCryptFreeObject(handle) };
    }
}

struct Provider(NCRYPT_PROV_HANDLE);

impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and freed once.
        let _status = unsafe { NCryptFreeObject(self.0) };
    }
}

/// The key family and size of an imported key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum KeyFamily {
    Ecdsa(Curve),
    Rsa,
}

fn property(key: NCRYPT_KEY_HANDLE, name: *const u16, out: &mut [u8]) -> Result<usize, OsFailure> {
    let len = len32("NCryptGetProperty", out.len())?;
    let mut written = 0_u32;
    // SAFETY: the key is live; NCrypt writes at most `len` bytes.
    let code = unsafe { NCryptGetProperty(key, name, out.as_mut_ptr(), len, &raw mut written, 0) };
    hresult("NCryptGetProperty", code)?;
    Ok(usize_from(written))
}

impl SignKey {
    /// Import an unencrypted PKCS#8 `PrivateKeyInfo` into the software key
    /// storage provider as an ephemeral key.
    pub(crate) fn from_pkcs8(der: &[u8]) -> Result<(Self, KeyFamily), OsFailure> {
        let mut provider: NCRYPT_PROV_HANDLE = 0;
        // SAFETY: NCrypt opens the software provider into `provider`.
        let code =
            unsafe { NCryptOpenStorageProvider(&raw mut provider, MS_KEY_STORAGE_PROVIDER, 0) };
        hresult("NCryptOpenStorageProvider", code)?;
        let provider = Provider(provider);
        let len = len32("NCryptImportKey", der.len())?;
        let mut key: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: the provider is live; NCrypt parses and copies the DER.
        let code = unsafe {
            NCryptImportKey(
                provider.0,
                0,
                NCRYPT_PKCS8_PRIVATE_KEY_BLOB,
                ptr::null(),
                &raw mut key,
                der.as_ptr(),
                len,
                NCRYPT_SILENT_FLAG,
            )
        };
        hresult("NCryptImportKey", code)?;
        let signer = Self(Mutex::new(Handle(key)));

        let mut group = [0_u8; 32];
        let group_len = property(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, &mut group)?;
        let mut bits = [0_u8; 4];
        property(key, NCRYPT_LENGTH_PROPERTY, &mut bits)?;
        let bits = u32::from_ne_bytes(bits);
        let group = group.get(..group_len).unwrap_or_default();
        let family = if utf16_eq(group, "RSA") {
            KeyFamily::Rsa
        } else if utf16_eq(group, "ECDSA") || utf16_eq(group, "ECDH") {
            match bits {
                256 => KeyFamily::Ecdsa(Curve::P256),
                384 => KeyFamily::Ecdsa(Curve::P384),
                _ => return Err(OsFailure { step: "EC key size", code: 0 }),
            }
        } else {
            return Err(OsFailure { step: "key algorithm group", code: 0 });
        };
        Ok((signer, family))
    }

    /// Sign `message`; ECDSA signatures are returned as DER.
    pub(crate) fn sign(&self, kind: SignKind, message: &[u8]) -> Result<Vec<u8>, OsFailure> {
        let (digest, padding, flags) = match kind {
            SignKind::Ecdsa(digest) => (digest, Padding::None, 0),
            SignKind::RsaPss(digest) => (
                digest,
                Padding::Pss(BCRYPT_PSS_PADDING_INFO {
                    pszAlgId: digest_name(digest),
                    cbSalt: len32("PSS salt", digest_len(digest))?,
                }),
                NCRYPT_PAD_PSS_FLAG,
            ),
        };
        let mut hash = [0_u8; 64];
        let hash = hash.get_mut(..digest_len(digest)).unwrap_or_default();
        self::digest(digest, message, hash)?;
        let hash_len = len32("NCryptSignHash", hash.len())?;
        let guard = locked(&self.0);
        let mut size = 0_u32;
        // SAFETY: the key is live and locked; a null output asks for the size.
        let code = unsafe {
            NCryptSignHash(
                guard.0,
                padding.as_ptr(),
                hash.as_ptr(),
                hash_len,
                ptr::null_mut(),
                0,
                &raw mut size,
                flags,
            )
        };
        hresult("NCryptSignHash size", code)?;
        let mut sig = zeroed(usize_from(size))?;
        // SAFETY: as above, with `sig` writable for `size` bytes.
        let code = unsafe {
            NCryptSignHash(
                guard.0,
                padding.as_ptr(),
                hash.as_ptr(),
                hash_len,
                sig.as_mut_ptr(),
                size,
                &raw mut size,
                flags,
            )
        };
        drop(guard);
        hresult("NCryptSignHash", code)?;
        sig.truncate(usize_from(size));
        match kind {
            SignKind::Ecdsa(_) => ecdsa_der(&sig),
            SignKind::RsaPss(_) => Ok(sig),
        }
    }
}

/// Whether a NUL-terminated UTF-16 property value equals `text`.
fn utf16_eq(bytes: &[u8], text: &str) -> bool {
    let units = bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair));
    units.take_while(|&unit| unit != 0).eq(text.encode_utf16())
}

/// Fill `buf` from the system-preferred RNG.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), OsFailure> {
    for chunk in buf.chunks_mut(CHUNK) {
        let len = len32("BCryptGenRandom", chunk.len())?;
        // SAFETY: CNG writes `len` bytes into the chunk.
        let code = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                chunk.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        status("BCryptGenRandom", code)?;
    }
    Ok(())
}
