# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "blake3", "brotli", "cryptography>=47", "google-crc32c", "lz4", "pynacl", "xxhash", "zstandard",
# ]
# ///
"""Writes the known answers that the tests of all bindings read, with other implementations.

    uv run tests/vectors.py > tests/vectors.txt

The RSA key and the results of sealing are new each time.
"""

import gzip
import hashlib
import hmac
import zlib

import blake3
import brotli
import google_crc32c
import lz4.block
import lz4.frame
import nacl.bindings
import xxhash
import zstandard
from cryptography.hazmat.primitives import hashes, hpke
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mlkem,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.ciphers import aead
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

TEXT = b"Charon ferries the dead over the Styx. " * 4
FIELDS = ("data", "key", "nonce", "associated", "info", "signature")
ANY, FAILS = "?", "!"


def line(function, algorithm, expected, number=0, der=0, **fields):
    assert set(fields) <= set(FIELDS)
    parts = [fields.get(name, b"").hex() or "-" for name in FIELDS]
    if isinstance(expected, bytes):
        expected = expected.hex() or "-"
    print(function, algorithm, der, number, *parts, expected)


def key(length, start=1):
    return bytes((start + at) % 256 for at in range(length))


def flipped(data):
    return data[:-1] + bytes([data[-1] ^ 1])


def ciphers():
    def sealed(kind):
        return lambda *arguments: kind(arguments[0]).encrypt(*arguments[1:])

    def xchacha(secret, nonce, data, associated):
        seal = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt
        return seal(data, associated, nonce, secret)

    for name, size, nonce, seal in (
        ("AES_128_GCM", 16, 12, sealed(aead.AESGCM)),
        ("AES_256_GCM", 32, 12, sealed(aead.AESGCM)),
        ("CHACHA20_POLY1305", 32, 12, sealed(aead.ChaCha20Poly1305)),
        ("XCHACHA20_POLY1305", 32, 24, xchacha),
        ("AES_128_GCM_SIV", 16, 12, sealed(aead.AESGCMSIV)),
        ("AES_256_GCM_SIV", 32, 12, sealed(aead.AESGCMSIV)),
    ):
        same = {"key": key(size), "nonce": key(nonce, 99), "associated": b"header"}
        result = seal(same["key"], same["nonce"], TEXT, b"header")
        line("encrypt", name, result, data=TEXT, **same)
        line("decrypt", name, TEXT, data=result, **same)
        line("decrypt", name, FAILS, data=flipped(result), **same)


def digests():
    for name, digest in (
        ("SHA_256", hashlib.sha256(TEXT)),
        ("SHA_384", hashlib.sha384(TEXT)),
        ("SHA_512", hashlib.sha512(TEXT)),
        ("SHA3_256", hashlib.sha3_256(TEXT)),
        ("SHA3_384", hashlib.sha3_384(TEXT)),
        ("SHA3_512", hashlib.sha3_512(TEXT)),
        ("BLAKE2B_256", hashlib.blake2b(TEXT, digest_size=32)),
        ("BLAKE2B_512", hashlib.blake2b(TEXT)),
        ("BLAKE2S_256", hashlib.blake2s(TEXT)),
        ("BLAKE3", blake3.blake3(TEXT)),
    ):
        line("hash", name, digest.digest(), data=TEXT)
    line("hash", "BLAKE3_XOF", blake3.blake3(TEXT).digest(length=48), number=48, data=TEXT)
    line("hash", "SHAKE128", hashlib.shake_128(TEXT).digest(48), number=48, data=TEXT)
    line("hash", "SHAKE256", hashlib.shake_256(TEXT).digest(48), number=48, data=TEXT)
    line("hash", "SHAKE256", FAILS, number=65, data=TEXT)
    line("hash", "SHA_256", hashlib.sha256().digest())


def keyed():
    for name, digest in (
        ("HMAC_SHA_256", "sha256"),
        ("HMAC_SHA_384", "sha384"),
        ("HMAC_SHA_512", "sha512"),
        ("HMAC_SHA3_256", "sha3_256"),
        ("HMAC_SHA3_512", "sha3_512"),
    ):
        line("mac", name, hmac.digest(key(40), TEXT, digest), data=TEXT, key=key(40))
    tag = hashlib.blake2b(TEXT, key=key(40)).digest()
    line("mac", "BLAKE2B_MAC", tag, data=TEXT, key=key(40))
    line("mac", "BLAKE2S_MAC", hashlib.blake2s(TEXT, key=key(20)).digest(), data=TEXT, key=key(20))
    line("mac", "BLAKE3_KEYED", blake3.blake3(TEXT, key=key(32)).digest(), data=TEXT, key=key(32))
    for name, digest in (
        ("HKDF_SHA_256", hashes.SHA256()),
        ("HKDF_SHA_384", hashes.SHA384()),
        ("HKDF_SHA_512", hashes.SHA512()),
    ):
        result = HKDF(digest, 80, b"salt", b"purpose").derive(key(40))
        line("derive_key", name, result, number=80, key=key(40), nonce=b"salt", info=b"purpose")
    result = blake3.blake3(key(40), derive_key_context="charon test").digest(length=80)
    line("derive_key", "BLAKE3_DERIVE_KEY", result, number=80, key=key(40), info=b"charon test")


def pkcs8(secret):
    return secret.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())


def spki(secret):
    return secret.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def raw(public):
    return public.public_bytes(Encoding.Raw, PublicFormat.Raw)


def point(secret):
    public = secret.public_key()
    return public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def verified(name, public, signature, der):
    line("verify", name, b"", der=der, data=TEXT, key=public, signature=signature)
    line("verify", name, FAILS, der=der, data=TEXT + b".", key=public, signature=signature)


def signatures():
    secret = ed25519.Ed25519PrivateKey.from_private_bytes(key(32))
    signature = secret.sign(TEXT)
    line("sign", "ED25519", signature, data=TEXT, key=key(32))
    line("sign", "ED25519", signature, der=1, data=TEXT, key=pkcs8(secret))
    verified("ED25519", raw(secret.public_key()), signature, 0)
    verified("ED25519", spki(secret), signature, 1)
    for curve, name in ((ec.SECP256R1(), "P256"), (ec.SECP384R1(), "P384")):
        size = curve.key_size // 8
        secret = ec.derive_private_key(int.from_bytes(key(size)), curve)
        for digest in (hashes.SHA256(), hashes.SHA384()):
            full = f"ECDSA_{name}_SHA_{digest.digest_size * 8}"
            signature = secret.sign(TEXT, ec.ECDSA(digest, deterministic_signing=True))
            if digest.digest_size == size:
                line("sign", full, signature, data=TEXT, key=key(size))
                line("sign", full, signature, der=1, data=TEXT, key=pkcs8(secret))
            verified(full, point(secret), signature, 0)
            verified(full, spki(secret), signature, 1)
    secret = rsa.generate_private_key(65537, 2048)
    for digest in (hashes.SHA256(), hashes.SHA384(), hashes.SHA512()):
        bits = digest.digest_size * 8
        pss = padding.PSS(padding.MGF1(digest), digest.digest_size)
        line("sign", f"RSA_PSS_SHA_{bits}", ANY, der=1, data=TEXT, key=pkcs8(secret))
        verified(f"RSA_PSS_SHA_{bits}", spki(secret), secret.sign(TEXT, pss, digest), 1)
        signature = secret.sign(TEXT, padding.PKCS1v15(), digest)
        verified(f"RSA_PKCS1_SHA_{bits}", spki(secret), signature, 1)


def exchanges():
    own = x25519.X25519PrivateKey.from_private_bytes(key(32))
    other = x25519.X25519PrivateKey.from_private_bytes(key(32, 77)).public_key()
    line("exchange_key", "X25519", own.exchange(other), data=raw(other), key=key(32))
    line("exchange_key", "X25519", FAILS, data=bytes(32), key=key(32))
    for curve, name in ((ec.SECP256R1(), "P256"), (ec.SECP384R1(), "P384")):
        size = curve.key_size // 8
        own = ec.derive_private_key(int.from_bytes(key(size)), curve)
        other = ec.derive_private_key(int.from_bytes(key(size, 77)), curve)
        shared = own.exchange(ec.ECDH(), other.public_key())
        line("exchange_key", f"ECDH_{name}", shared, data=point(other), key=key(size))
    own = mlkem.MLKEM768PrivateKey.from_seed_bytes(key(64))
    shared, sent = own.public_key().encapsulate()
    line("exchange_key", "ML_KEM_768", shared, data=sent, key=key(64))


def sealing():
    curve = x25519.X25519PrivateKey.from_private_bytes(key(32))
    p256 = ec.derive_private_key(int.from_bytes(key(32)), ec.SECP256R1())
    p384 = ec.derive_private_key(int.from_bytes(key(48)), ec.SECP384R1())
    lattice = mlkem.MLKEM768PrivateKey.from_seed_bytes(key(64))
    kem, kdf, cipher = hpke.KEM, hpke.KDF, hpke.AEAD
    for name, own, secret, public, suite in (
        ("X25519_AES_128_GCM", curve, key(32), raw(curve.public_key()),
         (kem.X25519, kdf.HKDF_SHA256, cipher.AES_128_GCM)),
        ("X25519_CHACHA20_POLY1305", curve, key(32), raw(curve.public_key()),
         (kem.X25519, kdf.HKDF_SHA256, cipher.CHACHA20_POLY1305)),
        ("P256_AES_128_GCM", p256, key(32), point(p256),
         (kem.P256, kdf.HKDF_SHA256, cipher.AES_128_GCM)),
        ("P384_AES_256_GCM", p384, key(48), point(p384),
         (kem.P384, kdf.HKDF_SHA384, cipher.AES_256_GCM)),
        ("ML_KEM_768_AES_128_GCM", lattice, key(64), raw(lattice.public_key()),
         (kem.MLKEM768, kdf.HKDF_SHA256, cipher.AES_128_GCM)),
    ):
        sealed = hpke.Suite(*suite).encrypt(TEXT, own.public_key(), info=b"purpose")
        name = f"HPKE_{name}"
        line("seal", name, ANY, data=TEXT, key=public, associated=b"header", info=b"purpose")
        line("unseal", name, TEXT, data=sealed, key=secret, info=b"purpose")
        line("unseal", name, FAILS, data=sealed, key=secret, info=b"another")


def packing():
    raw_deflate = zlib.compressobj(wbits=-15)
    for name, packed in (
        ("ZSTD", zstandard.compress(TEXT)),
        ("LZ4_BLOCK", lz4.block.compress(TEXT, store_size=False)),
        ("LZ4_FRAME", lz4.frame.compress(TEXT)),
        ("DEFLATE", raw_deflate.compress(TEXT) + raw_deflate.flush()),
        ("GZIP", gzip.compress(TEXT, mtime=0)),
        ("ZLIB", zlib.compress(TEXT)),
        ("BROTLI", brotli.compress(TEXT)),
    ):
        line("compress", name, ANY, data=TEXT)
        line("decompress", name, TEXT, number=len(TEXT), data=packed)
        line("decompress", name, FAILS, number=len(TEXT) - 1, data=packed)


def sums():
    for name, seed, value in (
        ("CRC32", 0, zlib.crc32(TEXT)),
        ("CRC32C", 0, google_crc32c.value(TEXT)),
        ("ADLER32", 0, zlib.adler32(TEXT)),
        ("XXHASH64", 2**63 + 7, xxhash.xxh64_intdigest(TEXT, 2**63 + 7)),
        ("XXH3_64", 2**63 + 7, xxhash.xxh3_64_intdigest(TEXT, 2**63 + 7)),
    ):
        line("checksum", name, value.to_bytes(8), number=seed, data=TEXT)


print("# Written by vectors.py. Do not edit. Bytes are in hexadecimal, and - is empty.")
print("# function algorithm key_format number", *FIELDS, "result")
print("# The result ? is any success, and ! a failure. Of a checksum it is the value.")
for part in (ciphers, digests, keyed, signatures, exchanges, sealing, packing, sums):
    part()
