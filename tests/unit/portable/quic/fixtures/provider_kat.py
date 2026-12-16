"""Generate provider known-answer fixtures with OpenSSL (via pyca/cryptography)."""
import sys, pathlib
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding

out = pathlib.Path(sys.argv[1])
MSG = b"charon provider known answer"
raw_pub = lambda k: k.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
pkcs8 = lambda k: k.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
w = lambda name, data: (out / name).write_bytes(data)

p256 = ser.load_der_private_key((out / "leaf.key.der").read_bytes(), None)
assert p256.curve.name == "secp256r1"
p384 = ec.generate_private_key(ec.SECP384R1())
w("p384.key.der", pkcs8(p384))
for name, key, h in (("p256", p256, hashes.SHA256()), ("p384", p384, hashes.SHA384())):
    w(f"{name}.pub", raw_pub(key))
    w(f"{name}.sig", key.sign(MSG, ec.ECDSA(h)))
    peer = ec.generate_private_key(key.curve)
    size = key.curve.key_size // 8
    w(f"{name}.d", key.private_numbers().private_value.to_bytes(size, "big"))
    w(f"{name}.peer", raw_pub(peer))
    w(f"{name}.shared", key.exchange(ec.ECDH(), peer.public_key()))
# Cross pairs: the digest size differs from the curve size.
w("p256-sha384.sig", p256.sign(MSG, ec.ECDSA(hashes.SHA384())))
w("p384-sha256.sig", p384.sign(MSG, ec.ECDSA(hashes.SHA256())))

r = rsa.generate_private_key(65537, 2048)
w("rsa.key.der", pkcs8(r))
w("rsa.pub", r.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.PKCS1))
for h in (hashes.SHA256(), hashes.SHA384(), hashes.SHA512()):
    bits = h.digest_size * 8
    w(f"rsa-pss-sha{bits}.sig", r.sign(MSG, padding.PSS(padding.MGF1(h), h.digest_size), h))
    w(f"rsa-pkcs1-sha{bits}.sig", r.sign(MSG, padding.PKCS1v15(), h))
