"""Cryptography, compression and checksums, against other implementations."""

from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest

import charon
from charon import errors

if TYPE_CHECKING:
    from collections.abc import Callable

    from charon._compute import (
        Checksum,
        Cipher,
        Compression,
        Hash,
        KeyDerivation,
        KeyExchange,
        Mac,
        SealSuite,
        SignatureScheme,
    )

    type Started = charon.Operation[bytes] | charon.Operation[int] | charon.Operation[None]

LIMIT = 20
VECTORS = Path(__file__).parents[2] / "c" / "tests" / "vectors.txt"


def _bytes(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def test_vectors() -> None:
    lines = [one for one in VECTORS.read_text("ascii").splitlines() if not one.startswith("#")]
    assert len(lines) > 100
    with charon.Engine() as engine:
        for line in lines:
            _check(engine, line)


def _check(engine: charon.Engine, line: str) -> None:
    function, name, der, digits, *fields, wanted = line.split()
    number = int(digits)
    data, key, nonce, associated, info, signature = map(_bytes, fields)
    name = name.lower().replace("_", "-").removeprefix("hpke-")
    record = der == "1"
    calls: dict[str, Callable[[], Started]] = {
        "encrypt": lambda: engine.encrypt(cast("Cipher", name), key, nonce, data, associated),
        "decrypt": lambda: engine.decrypt(cast("Cipher", name), key, nonce, data, associated),
        "hash": lambda: engine.hash(cast("Hash", name), data, number),
        "mac": lambda: engine.mac(cast("Mac", name), key, data),
        "derive_key": lambda: engine.derive_key(
            cast("KeyDerivation", name), key, number, salt=nonce, info=info
        ),
        "sign": lambda: engine.sign(cast("SignatureScheme", name), key, data, der=record),
        "verify": lambda: engine.verify(
            cast("SignatureScheme", name), key, data, signature, der=record
        ),
        "exchange_key": lambda: engine.exchange_key(cast("KeyExchange", name), key, data),
        "seal": lambda: engine.seal(
            cast("SealSuite", name), key, data, info=info, associated=associated
        ),
        "unseal": lambda: engine.unseal(
            cast("SealSuite", name), key, data, info=info, associated=associated
        ),
        "compress": lambda: engine.compress(cast("Compression", name), data, number),
        "decompress": lambda: engine.decompress(cast("Compression", name), data, number),
        "checksum": lambda: engine.checksum(cast("Checksum", name), data, number),
    }
    if wanted == "!":
        with pytest.raises(errors.CharonError):
            _ = calls[function]().result(LIMIT)
        return
    result = calls[function]().result(LIMIT)
    if wanted == "?":
        assert result, line
    elif function == "checksum":
        assert result == int(wanted, 16), line
    else:
        # A right signature gives nothing.
        assert (b"" if result is None else result) == _bytes(wanted), line


def test_refusals() -> None:
    with charon.Engine() as engine:
        with pytest.raises(errors.InvalidInputError):
            _ = engine.encrypt("aes-128-gcm", b"short", bytes(12), b"")
        with pytest.raises(errors.InvalidInputError):
            _ = engine.hash("shake128", b"", 65)
