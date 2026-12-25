"""Cryptography, compression and checksums."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal, TypedDict, Unpack

import charon._native as native
from charon._files import number_of
from charon._operation import Operation

if TYPE_CHECKING:
    from collections.abc import Buffer

    from charon._operation import Pending

type Cipher = Literal[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "xchacha20-poly1305",
    "aes-128-gcm-siv",
    "aes-256-gcm-siv",
]
type Hash = Literal[
    "sha-256",
    "sha-384",
    "sha-512",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "blake2b-256",
    "blake2b-512",
    "blake2s-256",
    "blake3",
    "blake3-xof",
    "shake128",
    "shake256",
]
type Mac = Literal[
    "hmac-sha-256",
    "hmac-sha-384",
    "hmac-sha-512",
    "hmac-sha3-256",
    "hmac-sha3-512",
    "blake2b-mac",
    "blake2s-mac",
    "blake3-keyed",
]
type KeyDerivation = Literal[
    "hkdf-sha-256",
    "hkdf-sha-384",
    "hkdf-sha-512",
    "blake3-derive-key",
]
type SignatureScheme = Literal[
    "ed25519",
    "ecdsa-p256-sha-256",
    "ecdsa-p256-sha-384",
    "ecdsa-p384-sha-256",
    "ecdsa-p384-sha-384",
    "rsa-pss-sha-256",
    "rsa-pss-sha-384",
    "rsa-pss-sha-512",
    "rsa-pkcs1-sha-256",
    "rsa-pkcs1-sha-384",
    "rsa-pkcs1-sha-512",
]
type KeyExchange = Literal[
    "x25519",
    "ecdh-p256",
    "ecdh-p384",
    "ml-kem-768",
]
type SealSuite = Literal[
    "x25519-aes-128-gcm",
    "x25519-chacha20-poly1305",
    "p256-aes-128-gcm",
    "p384-aes-256-gcm",
    "ml-kem-768-aes-128-gcm",
]
type Compression = Literal[
    "zstd",
    "lz4-block",
    "lz4-frame",
    "deflate",
    "gzip",
    "zlib",
    "brotli",
]
type Checksum = Literal[
    "crc32",
    "crc32c",
    "adler32",
    "xxhash64",
    "xxh3-64",
]

_CIPHER: dict[Cipher, int] = {
    "aes-128-gcm": 0x101,
    "aes-256-gcm": 0x102,
    "chacha20-poly1305": 0x103,
    "xchacha20-poly1305": 0x104,
    "aes-128-gcm-siv": 0x105,
    "aes-256-gcm-siv": 0x106,
}
_HASH: dict[Hash, int] = {
    "sha-256": 0x201,
    "sha-384": 0x202,
    "sha-512": 0x203,
    "sha3-256": 0x204,
    "sha3-384": 0x205,
    "sha3-512": 0x206,
    "blake2b-256": 0x207,
    "blake2b-512": 0x208,
    "blake2s-256": 0x209,
    "blake3": 0x20A,
    "blake3-xof": 0x20B,
    "shake128": 0x20C,
    "shake256": 0x20D,
}
_MAC: dict[Mac, int] = {
    "hmac-sha-256": 0x301,
    "hmac-sha-384": 0x302,
    "hmac-sha-512": 0x303,
    "hmac-sha3-256": 0x304,
    "hmac-sha3-512": 0x305,
    "blake2b-mac": 0x306,
    "blake2s-mac": 0x307,
    "blake3-keyed": 0x308,
}
_KEYDERIVATION: dict[KeyDerivation, int] = {
    "hkdf-sha-256": 0x401,
    "hkdf-sha-384": 0x402,
    "hkdf-sha-512": 0x403,
    "blake3-derive-key": 0x404,
}
_SIGNATURESCHEME: dict[SignatureScheme, int] = {
    "ed25519": 0x501,
    "ecdsa-p256-sha-256": 0x502,
    "ecdsa-p256-sha-384": 0x503,
    "ecdsa-p384-sha-256": 0x504,
    "ecdsa-p384-sha-384": 0x505,
    "rsa-pss-sha-256": 0x506,
    "rsa-pss-sha-384": 0x507,
    "rsa-pss-sha-512": 0x508,
    "rsa-pkcs1-sha-256": 0x509,
    "rsa-pkcs1-sha-384": 0x50A,
    "rsa-pkcs1-sha-512": 0x50B,
}
_KEYEXCHANGE: dict[KeyExchange, int] = {
    "x25519": 0x601,
    "ecdh-p256": 0x602,
    "ecdh-p384": 0x603,
    "ml-kem-768": 0x604,
}
_SEALSUITE: dict[SealSuite, int] = {
    "x25519-aes-128-gcm": 0x701,
    "x25519-chacha20-poly1305": 0x702,
    "p256-aes-128-gcm": 0x703,
    "p384-aes-256-gcm": 0x704,
    "ml-kem-768-aes-128-gcm": 0x705,
}
_COMPRESSION: dict[Compression, int] = {
    "zstd": 0x801,
    "lz4-block": 0x802,
    "lz4-frame": 0x803,
    "deflate": 0x804,
    "gzip": 0x805,
    "zlib": 0x806,
    "brotli": 0x807,
}
_CHECKSUM: dict[Checksum, int] = {
    "crc32": 0x901,
    "crc32c": 0x902,
    "adler32": 0x903,
    "xxhash64": 0x904,
    "xxh3-64": 0x905,
}


class _Input(TypedDict, total=False):
    der: bool
    number: int
    data: Buffer
    key: Buffer
    nonce: Buffer
    associated: Buffer
    info: Buffer
    signature: Buffer


def _data(completion: native.Completion) -> bytes:
    return completion.data or b""


def _start(engine: native.Engine, name: str, tag: int, algorithm: int, given: _Input) -> int:
    return native.compute(
        engine,
        name,
        tag,
        algorithm,
        der=given.get("der", False),
        number=given.get("number", 0),
        data=memoryview(given.get("data", b"")).tobytes(),
        key=memoryview(given.get("key", b"")).tobytes(),
        nonce=memoryview(given.get("nonce", b"")).tobytes(),
        associated=memoryview(given.get("associated", b"")).tobytes(),
        info=memoryview(given.get("info", b"")).tobytes(),
        signature=memoryview(given.get("signature", b"")).tobytes(),
    )


class Computing:
    """What an engine computes on its workers.

    The library copies the input at once, and wipes its copies of keys, input and results of
    cryptography. It cannot wipe the objects of Python.
    """

    def __init__(self, inner: native.Engine, pending: Pending) -> None:
        self._inner: native.Engine = inner
        self._pending: Pending = pending

    def _compute(self, name: str, algorithm: int, **given: Unpack[_Input]) -> Operation[bytes]:
        return Operation(
            self._inner,
            self._pending,
            lambda tag: _start(self._inner, name, tag, algorithm, given),
            _data,
        )

    def encrypt(
        self, cipher: Cipher, key: Buffer, nonce: Buffer, data: Buffer, associated: Buffer = b""
    ) -> Operation[bytes]:
        """Encrypt data. The result is 16 bytes longer. Never use a nonce twice with one key.

        `associated`, at most 64 bytes, is only protected. The nonce has 12 bytes, and 24 for
        `"xchacha20-poly1305"`.
        """
        return self._compute(
            "encrypt",
            number_of(_CIPHER, cipher),
            key=key,
            nonce=nonce,
            data=data,
            associated=associated,
        )

    def decrypt(
        self, cipher: Cipher, key: Buffer, nonce: Buffer, data: Buffer, associated: Buffer = b""
    ) -> Operation[bytes]:
        """Decrypt what `encrypt` gave. If anything was changed, it raises InvalidDataError."""
        return self._compute(
            "decrypt",
            number_of(_CIPHER, cipher),
            key=key,
            nonce=nonce,
            data=data,
            associated=associated,
        )

    def hash(self, function: Hash, data: Buffer, size: int = 0) -> Operation[bytes]:
        """Compute a digest. `size` is only for `"blake3-xof"`, `"shake128"` and `"shake256"`.

        They give 1 to 64 bytes.
        """
        return self._compute("hash", number_of(_HASH, function), data=data, number=size)

    def mac(self, function: Mac, key: Buffer, data: Buffer) -> Operation[bytes]:
        """Compute a tag. Compare tags with `hmac.compare_digest`."""
        return self._compute("mac", number_of(_MAC, function), key=key, data=data)

    def derive_key(
        self,
        function: KeyDerivation,
        key: Buffer,
        size: int,
        *,
        salt: Buffer = b"",
        info: Buffer = b"",
    ) -> Operation[bytes]:
        """Derive `size` bytes, at most 1024. The salt has at most 64 bytes and `info` 128."""
        return self._compute(
            "derive_key",
            number_of(_KEYDERIVATION, function),
            key=key,
            number=size,
            nonce=salt,
            info=info,
        )

    def sign(
        self, scheme: SignatureScheme, key: Buffer, data: Buffer, *, der: bool = False
    ) -> Operation[bytes]:
        """Sign data with a secret key. ECDSA signatures are in DER.

        With `der` the key is a PKCS #8 record, which RSA needs, and else as the scheme has it.
        """
        number = number_of(_SIGNATURESCHEME, scheme)
        return self._compute("sign", number, key=key, data=data, der=der)

    def verify(
        self,
        scheme: SignatureScheme,
        key: Buffer,
        data: Buffer,
        signature: Buffer,
        *,
        der: bool = False,
    ) -> Operation[None]:
        """Verify a signature with a public key. It raises if the signature is wrong.

        With `der` the key is an SPKI record, which RSA needs.
        """
        number = number_of(_SIGNATURESCHEME, scheme)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: _start(
                self._inner,
                "verify",
                tag,
                number,
                {"key": key, "data": data, "signature": signature, "der": der},
            ),
            lambda _: None,
        )

    def exchange_key(self, exchange: KeyExchange, secret: Buffer, peer: Buffer) -> Operation[bytes]:
        """Agree on a secret from the own secret key and the public key of the other side.

        Derive keys from it. For `"ml-kem-768"`, `peer` is what the other side encapsulated.
        """
        return self._compute(
            "exchange_key", number_of(_KEYEXCHANGE, exchange), key=secret, data=peer
        )

    def seal(
        self,
        suite: SealSuite,
        public_key: Buffer,
        data: Buffer,
        *,
        info: Buffer = b"",
        associated: Buffer = b"",
    ) -> Operation[bytes]:
        """Encrypt data for the owner of a public key, with HPKE.

        `info`, at most 128 bytes, and `associated`, at most 64, are only bound to it.
        """
        return self._compute(
            "seal",
            number_of(_SEALSUITE, suite),
            key=public_key,
            data=data,
            info=info,
            associated=associated,
        )

    def unseal(
        self,
        suite: SealSuite,
        secret_key: Buffer,
        data: Buffer,
        *,
        info: Buffer = b"",
        associated: Buffer = b"",
    ) -> Operation[bytes]:
        """Decrypt what `seal` gave, with the same `info` and `associated`, or raise."""
        return self._compute(
            "unseal",
            number_of(_SEALSUITE, suite),
            key=secret_key,
            data=data,
            info=info,
            associated=associated,
        )

    def compress(self, form: Compression, data: Buffer, level: int = 0) -> Operation[bytes]:
        """Compress data. The level 0 is the usual one."""
        return self._compute("compress", number_of(_COMPRESSION, form), data=data, number=level)

    def decompress(self, form: Compression, data: Buffer, most: int = 0) -> Operation[bytes]:
        """Decompress data, or raise if the result is longer than `most`, at most 64 MiB.

        0 means 16 MiB and 100 times the input.
        """
        return self._compute("decompress", number_of(_COMPRESSION, form), data=data, number=most)

    def checksum(self, function: Checksum, data: Buffer, seed: int = 0) -> Operation[int]:
        """Compute a checksum. It protects from accidents, not from attackers.

        The seed is for `"xxhash64"` and `"xxh3-64"`.
        """
        number = number_of(_CHECKSUM, function)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: _start(
                self._inner, "checksum", tag, number, {"data": data, "number": seed}
            ),
            lambda completion: completion.value or 0,
        )
