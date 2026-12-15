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
    BCRYPT_ECCKEY_BLOB, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDH_P256_ALG_HANDLE,
    BCRYPT_ECDH_P384_ALG_HANDLE, BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_ECDH_PUBLIC_P384_MAGIC,
    BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_P384_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
    BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_FLAGS, BCRYPT_HASH_HANDLE,
    BCRYPT_HMAC_SHA256_ALG_HANDLE, BCRYPT_HMAC_SHA384_ALG_HANDLE, BCRYPT_HMAC_SHA512_ALG_HANDLE,
    BCRYPT_KDF_RAW_SECRET, BCRYPT_KEY_HANDLE, BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS,
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO, BCRYPT_RSA_ALG_HANDLE, BCRYPT_RSAKEY_BLOB,
    BCRYPT_RSAPUBLIC_BLOB, BCRYPT_SECRET_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCRYPT_SHA256_ALGORITHM,
    BCRYPT_SHA384_ALG_HANDLE, BCRYPT_SHA384_ALGORITHM, BCRYPT_SHA512_ALG_HANDLE,
    BCRYPT_SHA512_ALGORITHM, BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptCreateHash, BCryptDecrypt,
    BCryptDeriveKey, BCryptDestroyHash, BCryptDestroyKey, BCryptDestroySecret, BCryptDuplicateHash,
    BCryptEncrypt, BCryptExportKey, BCryptFinalizeKeyPair, BCryptFinishHash, BCryptGenRandom,
    BCryptGenerateKeyPair, BCryptGenerateSymmetricKey, BCryptHash, BCryptHashData,
    BCryptImportKeyPair, BCryptSecretAgreement, BCryptVerifySignature, CERT_ECC_SIGNATURE,
    CNG_RSA_PUBLIC_KEY_BLOB, CRYPT_INTEGER_BLOB, CryptDecodeObjectEx, CryptEncodeObjectEx,
    MS_KEY_STORAGE_PROVIDER, NCRYPT_ALGORITHM_GROUP_PROPERTY, NCRYPT_KEY_HANDLE,
    NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PSS_FLAG, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NCRYPT_PROV_HANDLE,
    NCRYPT_SILENT_FLAG, NCryptFreeObject, NCryptGetProperty, NCryptImportKey,
    NCryptOpenStorageProvider, NCryptSignHash, X509_ASN_ENCODING, X509_ECC_SIGNATURE,
};

use crate::num::usize_from;
use crate::quic::provider::{Curve, Digest, OsFailure, SignKind, VerifyKind};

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

/// An uncompressed SEC1 point, `04 || X || Y`.
const fn point_len(curve: Curve) -> usize {
    match curve {
        Curve::P256 => 65,
        Curve::P384 => 97,
    }
}

/// A `BCRYPT_ECCPUBLIC_BLOB`: the 8-byte `BCRYPT_ECCKEY_BLOB` header, then
/// `X || Y`.
const fn blob_len(curve: Curve) -> usize {
    match curve {
        Curve::P256 => 72,
        Curve::P384 => 104,
    }
}

const _: () = assert!(size_of::<BCRYPT_ECCKEY_BLOB>() == 8);

/// A `BCRYPT_ECCPUBLIC_BLOB` from an uncompressed SEC1 point `04 || X || Y`.
fn ecc_public_blob(curve: Curve, magic: u32, point: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let field = field_len(curve);
    let Some((&0x04, xy)) = point.split_first() else {
        return Err(OsFailure { step: "EC point form", code: 0 });
    };
    if xy.len() != xy_len(curve) {
        return Err(OsFailure { step: "EC point length", code: 0 });
    }
    let header = BCRYPT_ECCKEY_BLOB { dwMagic: magic, cbKey: len32("EC point", field)? };
    let mut blob = Vec::with_capacity(blob_len(curve));
    blob.extend_from_slice(&header.dwMagic.to_ne_bytes());
    blob.extend_from_slice(&header.cbKey.to_ne_bytes());
    blob.extend_from_slice(xy);
    Ok(blob)
}

/// An ephemeral ECDH private key.
pub(crate) struct EcdhKey {
    key: Mutex<KeyPair>,
    curve: Curve,
}

const fn ecdh_alg(curve: Curve) -> (BCRYPT_ALG_HANDLE, u32, u32) {
    match curve {
        Curve::P256 => (BCRYPT_ECDH_P256_ALG_HANDLE, 256, BCRYPT_ECDH_PUBLIC_P256_MAGIC),
        Curve::P384 => (BCRYPT_ECDH_P384_ALG_HANDLE, 384, BCRYPT_ECDH_PUBLIC_P384_MAGIC),
    }
}

impl EcdhKey {
    /// A fresh key pair and its public point `04 || X || Y`.
    pub(crate) fn generate(curve: Curve) -> Result<(Self, Vec<u8>), OsFailure> {
        let (alg, bits, _magic) = ecdh_alg(curve);
        let mut handle: BCRYPT_KEY_HANDLE = ptr::null_mut();
        // SAFETY: CNG allocates the key; it is finalized before any use.
        let code = unsafe { BCryptGenerateKeyPair(alg, &raw mut handle, bits, 0) };
        status("BCryptGenerateKeyPair", code)?;
        let key = KeyPair(Handle(handle));
        // SAFETY: the key is live and not yet finalized.
        let code = unsafe { BCryptFinalizeKeyPair(key.0.0, 0) };
        status("BCryptFinalizeKeyPair", code)?;

        let header = size_of::<BCRYPT_ECCKEY_BLOB>();
        let mut blob = vec![0_u8; blob_len(curve)];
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
        let mut point = Vec::with_capacity(point_len(curve));
        point.push(0x04);
        point.extend_from_slice(blob.get(header..).unwrap_or_default());
        Ok((Self { key: Mutex::new(key), curve }, point))
    }

    /// The raw shared secret (the x-coordinate, big-endian) with `peer`.
    pub(crate) fn agree(self, peer: &[u8]) -> Result<Vec<u8>, OsFailure> {
        let (alg, _bits, magic) = ecdh_alg(self.curve);
        let own = self.key.into_inner().unwrap_or_else(PoisonError::into_inner);
        let blob = ecc_public_blob(self.curve, magic, peer)?;
        let peer = KeyPair::import(alg, BCRYPT_ECCPUBLIC_BLOB, &blob)?;
        let mut secret: BCRYPT_SECRET_HANDLE = ptr::null_mut();
        // SAFETY: both keys are live; CNG allocates the secret.
        let code = unsafe { BCryptSecretAgreement(own.0.0, peer.0.0, &raw mut secret, 0) };
        status("BCryptSecretAgreement", code)?;
        let secret = SecretHandle(secret);
        let mut out = vec![0_u8; field_len(self.curve)];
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
        // BCRYPT_KDF_RAW_SECRET is little-endian (BCryptDeriveKey remarks).
        out.reverse();
        Ok(out)
    }
}

#[cfg(test)]
impl EcdhKey {
    /// A fixed key pair, for known-answer tests: scalar `d` and its point.
    pub(crate) fn from_private(curve: Curve, d: &[u8], point: &[u8]) -> Result<Self, OsFailure> {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_ECCPRIVATE_BLOB, BCRYPT_ECDH_PRIVATE_P256_MAGIC, BCRYPT_ECDH_PRIVATE_P384_MAGIC,
        };
        let (alg, _bits, _public) = ecdh_alg(curve);
        let magic = match curve {
            Curve::P256 => BCRYPT_ECDH_PRIVATE_P256_MAGIC,
            Curve::P384 => BCRYPT_ECDH_PRIVATE_P384_MAGIC,
        };
        let mut blob = ecc_public_blob(curve, magic, point)?;
        blob.extend_from_slice(d);
        let key = KeyPair::import(alg, BCRYPT_ECCPRIVATE_BLOB, &blob)?;
        Ok(Self { key: Mutex::new(key), curve })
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

/// Decode with crypt32 into a buffer sized by a first call.
fn decode(kind: *const u8, der: &[u8]) -> Result<Vec<u8>, OsFailure> {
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
    // u64 elements keep the decoded structure's pointers aligned.
    let mut out = vec![0_u64; usize_from(size).div_ceil(8)];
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
    Ok(out.iter().flat_map(|word| word.to_ne_bytes()).take(usize_from(size)).collect())
}

/// Copy a little-endian crypt32 integer into a big-endian field of `field`
/// bytes, refusing a value that does not fit.
fn be_field(blob: &CRYPT_INTEGER_BLOB, field: usize, out: &mut Vec<u8>) -> Result<(), OsFailure> {
    let len = usize_from(blob.cbData);
    // SAFETY: crypt32 set `pbData` to `cbData` bytes inside the decode buffer,
    // which the caller keeps alive.
    let le = unsafe { core::slice::from_raw_parts(blob.pbData, len) };
    let trimmed = match le.iter().rposition(|&b| b != 0) {
        Some(top) => le.get(..=top).unwrap_or_default(),
        None => &[],
    };
    if trimmed.len() > field {
        return Err(OsFailure { step: "ECDSA integer length", code: 0 });
    }
    let mut be = vec![0_u8; field];
    for (slot, byte) in be.iter_mut().rev().zip(trimmed) {
        *slot = *byte;
    }
    out.extend_from_slice(&be);
    Ok(())
}

/// A DER ECDSA signature as CNG's fixed-width `r || s`.
fn ecdsa_raw(curve: Curve, der: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let decoded = decode(X509_ECC_SIGNATURE, der)?;
    if decoded.len() < size_of::<CERT_ECC_SIGNATURE>() {
        return Err(OsFailure { step: "X509_ECC_SIGNATURE size", code: 0 });
    }
    // SAFETY: crypt32 wrote a CERT_ECC_SIGNATURE at the start of the buffer;
    // the read is unaligned-safe.
    let sig = unsafe { ptr::read_unaligned(decoded.as_ptr().cast::<CERT_ECC_SIGNATURE>()) };
    let field = field_len(curve);
    let mut raw = Vec::with_capacity(xy_len(curve));
    be_field(&sig.r, field, &mut raw)?;
    be_field(&sig.s, field, &mut raw)?;
    Ok(raw)
}

/// CNG's fixed-width ECDSA `r || s` as DER.
fn ecdsa_der(raw: &[u8]) -> Result<Vec<u8>, OsFailure> {
    let (r, s) = raw.split_at(raw.len() / 2);
    // crypt32 integers are little-endian.
    let mut r_le: Vec<u8> = r.iter().rev().copied().collect();
    let mut s_le: Vec<u8> = s.iter().rev().copied().collect();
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
    let mut der = vec![0_u8; usize_from(size)];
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
                (digest, key, signature.to_vec(), Padding::Pss(pss), BCRYPT_PAD_PSS)
            }
            VerifyKind::RsaPkcs1(digest) => {
                let key = rsa_public(public_key)?;
                let pkcs1 = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: digest_name(digest) };
                (digest, key, signature.to_vec(), Padding::Pkcs1(pkcs1), BCRYPT_PAD_PKCS1)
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
    if blob.len() < size_of::<BCRYPT_RSAKEY_BLOB>() {
        return Err(OsFailure { step: "CNG_RSA_PUBLIC_KEY_BLOB size", code: 0 });
    }
    // SAFETY: crypt32 wrote a BCRYPT_RSAKEY_BLOB header at the start.
    let header = unsafe { ptr::read_unaligned(blob.as_ptr().cast::<BCRYPT_RSAKEY_BLOB>()) };
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&header.BitLength) {
        return Err(OsFailure { step: "RSA modulus size", code: 0 });
    }
    KeyPair::import(BCRYPT_RSA_ALG_HANDLE, BCRYPT_RSAPUBLIC_BLOB, &blob)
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
        let mut sig = vec![0_u8; usize_from(size)];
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
