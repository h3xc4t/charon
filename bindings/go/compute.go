package charon

import (
	"context"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// Cipher is a cipher that encrypts and authenticates.
type Cipher uint32

// The algorithms of Cipher.
const (
	// AES128GCM is AES-128-GCM.
	AES128GCM Cipher = 0x101
	// AES256GCM is AES-256-GCM.
	AES256GCM Cipher = 0x102
	// ChaCha20Poly1305 is ChaCha20-Poly1305.
	ChaCha20Poly1305 Cipher = 0x103
	// XChaCha20Poly1305 is XChaCha20-Poly1305, whose nonce has 24 bytes.
	XChaCha20Poly1305 Cipher = 0x104
	// AES128GCMSIV is AES-128-GCM-SIV.
	AES128GCMSIV Cipher = 0x105
	// AES256GCMSIV is AES-256-GCM-SIV.
	AES256GCMSIV Cipher = 0x106
)

// Hash is a hash function.
type Hash uint32

// The algorithms of Hash.
const (
	// SHA256 is SHA-256.
	SHA256 Hash = 0x201
	// SHA384 is SHA-384.
	SHA384 Hash = 0x202
	// SHA512 is SHA-512.
	SHA512 Hash = 0x203
	// SHA3_256 is SHA3-256.
	SHA3_256 Hash = 0x204 //nolint:revive // The name of package crypto.
	// SHA3_384 is SHA3-384.
	SHA3_384 Hash = 0x205 //nolint:revive // The name of package crypto.
	// SHA3_512 is SHA3-512.
	SHA3_512 Hash = 0x206 //nolint:revive // The name of package crypto.
	// BLAKE2b256 is BLAKE2b with 32 bytes.
	BLAKE2b256 Hash = 0x207
	// BLAKE2b512 is BLAKE2b with 64 bytes.
	BLAKE2b512 Hash = 0x208
	// BLAKE2s256 is BLAKE2s with 32 bytes.
	BLAKE2s256 Hash = 0x209
	// BLAKE3 is BLAKE3 with 32 bytes.
	BLAKE3 Hash = 0x20a
	// BLAKE3XOF is BLAKE3 with 1 to 64 bytes, which length tells.
	BLAKE3XOF Hash = 0x20b
	// SHAKE128 is SHAKE128 with 1 to 64 bytes, which length tells.
	SHAKE128 Hash = 0x20c
	// SHAKE256 is SHAKE256 with 1 to 64 bytes, which length tells.
	SHAKE256 Hash = 0x20d
)

// MAC is a message authentication code.
type MAC uint32

// The algorithms of MAC.
const (
	// HMACSHA256 is HMAC with SHA-256.
	HMACSHA256 MAC = 0x301
	// HMACSHA384 is HMAC with SHA-384.
	HMACSHA384 MAC = 0x302
	// HMACSHA512 is HMAC with SHA-512.
	HMACSHA512 MAC = 0x303
	// HMACSHA3_256 is HMAC with SHA3-256.
	HMACSHA3_256 MAC = 0x304 //nolint:revive // As the hash.
	// HMACSHA3_512 is HMAC with SHA3-512.
	HMACSHA3_512 MAC = 0x305 //nolint:revive // As the hash.
	// BLAKE2bMAC is BLAKE2b with a key of 1 to 64 bytes.
	BLAKE2bMAC MAC = 0x306
	// BLAKE2sMAC is BLAKE2s with a key of 1 to 32 bytes.
	BLAKE2sMAC MAC = 0x307
	// BLAKE3Keyed is BLAKE3 with a key of 32 bytes.
	BLAKE3Keyed MAC = 0x308
)

// KeyDerivation is a function that derives keys.
type KeyDerivation uint32

// The algorithms of KeyDerivation.
const (
	// HKDFSHA256 is HKDF with SHA-256.
	HKDFSHA256 KeyDerivation = 0x401
	// HKDFSHA384 is HKDF with SHA-384.
	HKDFSHA384 KeyDerivation = 0x402
	// HKDFSHA512 is HKDF with SHA-512.
	HKDFSHA512 KeyDerivation = 0x403
	// BLAKE3DeriveKey is BLAKE3 with a context in UTF-8 as info.
	BLAKE3DeriveKey KeyDerivation = 0x404
)

// SignatureScheme is a signature scheme.
type SignatureScheme uint32

// The algorithms of SignatureScheme.
const (
	// Ed25519 is Ed25519.
	Ed25519 SignatureScheme = 0x501
	// ECDSAP256SHA256 is ECDSA on P-256 with SHA-256.
	ECDSAP256SHA256 SignatureScheme = 0x502
	// ECDSAP256SHA384 is ECDSA on P-256 with SHA-384, only to verify.
	ECDSAP256SHA384 SignatureScheme = 0x503
	// ECDSAP384SHA256 is ECDSA on P-384 with SHA-256, only to verify.
	ECDSAP384SHA256 SignatureScheme = 0x504
	// ECDSAP384SHA384 is ECDSA on P-384 with SHA-384.
	ECDSAP384SHA384 SignatureScheme = 0x505
	// RSAPSSSHA256 is RSA-PSS with SHA-256.
	RSAPSSSHA256 SignatureScheme = 0x506
	// RSAPSSSHA384 is RSA-PSS with SHA-384.
	RSAPSSSHA384 SignatureScheme = 0x507
	// RSAPSSSHA512 is RSA-PSS with SHA-512.
	RSAPSSSHA512 SignatureScheme = 0x508
	// RSAPKCS1SHA256 is RSA of PKCS #1 1.5 with SHA-256, only to verify.
	RSAPKCS1SHA256 SignatureScheme = 0x509
	// RSAPKCS1SHA384 is RSA of PKCS #1 1.5 with SHA-384, only to verify.
	RSAPKCS1SHA384 SignatureScheme = 0x50a
	// RSAPKCS1SHA512 is RSA of PKCS #1 1.5 with SHA-512, only to verify.
	RSAPKCS1SHA512 SignatureScheme = 0x50b
)

// KeyExchange is a way to agree on a secret.
type KeyExchange uint32

// The algorithms of KeyExchange.
const (
	// X25519 is X25519.
	X25519 KeyExchange = 0x601
	// ECDHP256 is ECDH on P-256. The key of the other side is an uncompressed point.
	ECDHP256 KeyExchange = 0x602
	// ECDHP384 is ECDH on P-384. The key of the other side is an uncompressed point.
	ECDHP384 KeyExchange = 0x603
	// MLKEM768 is ML-KEM-768. The key is the seed of 64 bytes, and data the encapsulated secret.
	MLKEM768 KeyExchange = 0x604
)

// SealSuite is what seals data for the owner of a key: HPKE with a key exchange and a cipher.
type SealSuite uint32

// The algorithms of SealSuite.
const (
	// SealX25519AES128GCM is HPKE with X25519, HKDF-SHA256 and AES-128-GCM.
	SealX25519AES128GCM SealSuite = 0x701
	// SealX25519ChaCha20Poly1305 is HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305.
	SealX25519ChaCha20Poly1305 SealSuite = 0x702
	// SealP256AES128GCM is HPKE with P-256, HKDF-SHA256 and AES-128-GCM.
	SealP256AES128GCM SealSuite = 0x703
	// SealP384AES256GCM is HPKE with P-384, HKDF-SHA384 and AES-256-GCM.
	SealP384AES256GCM SealSuite = 0x704
	// SealMLKEM768AES128GCM is HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM.
	SealMLKEM768AES128GCM SealSuite = 0x705
)

// Compression is a compressed format.
type Compression uint32

// The algorithms of Compression.
const (
	// Zstd is Zstandard.
	Zstd Compression = 0x801
	// LZ4Block is LZ4 without a frame.
	LZ4Block Compression = 0x802
	// LZ4Frame is LZ4 with a frame.
	LZ4Frame Compression = 0x803
	// Deflate is DEFLATE without a header.
	Deflate Compression = 0x804
	// Gzip is gzip.
	Gzip Compression = 0x805
	// Zlib is zlib.
	Zlib Compression = 0x806
	// Brotli is Brotli.
	Brotli Compression = 0x807
)

// Checksum is a checksum.
type Checksum uint32

// The algorithms of Checksum.
const (
	// CRC32 is CRC-32 of IEEE 802.3.
	CRC32 Checksum = 0x901
	// CRC32C is CRC-32C.
	CRC32C Checksum = 0x902
	// Adler32 is Adler-32.
	Adler32 Checksum = 0x903
	// XXHash64 is xxHash64. It takes a seed.
	XXHash64 Checksum = 0x904
	// XXH3 is XXH3 with 64 bits. It takes a seed.
	XXH3 Checksum = 0x905
)

// Key is a key for signatures.
type Key struct {
	Bytes []byte
	// DER tells that it is a record, PKCS #8 for a secret key and SPKI for a public one, and not as the
	// scheme has it. RSA needs one.
	DER bool
}

// SealContext is what a sealed message is bound to. Both sides must give the same.
type SealContext struct {
	// Info has at most 128 bytes.
	Info []byte
	// Associated has at most 64 bytes.
	Associated []byte
}

// The library copies the input at once, and wipes its copies of keys, input and results of
// cryptography. It cannot wipe the memory of Go.
func (e *Engine) compute(ctx context.Context, function ffi.Function, input ffi.Input) (ffi.Completion, error) {
	return e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Compute(function, input, tag)
	})
}

func (e *Engine) result(ctx context.Context, function ffi.Function, input ffi.Input) ([]byte, error) {
	done, err := e.compute(ctx, function, input)
	return done.Data, err
}

// Encrypt encrypts data. The result is 16 bytes longer. Never use a nonce twice with one key. It
// has 12 bytes, and 24 for XChaCha20Poly1305. The associated bytes, at most 64, are only protected.
func (e *Engine) Encrypt(
	ctx context.Context, cipher Cipher, key, nonce, data, associated []byte,
) ([]byte, error) {
	return e.result(ctx, ffi.Encrypt, ffi.Input{
		Algorithm: uint32(cipher), Key: key, Nonce: nonce, Data: data, Associated: associated,
	})
}

// Decrypt decrypts what Encrypt gave. If anything was changed, it returns InvalidData.
func (e *Engine) Decrypt(
	ctx context.Context, cipher Cipher, key, nonce, data, associated []byte,
) ([]byte, error) {
	return e.result(ctx, ffi.Decrypt, ffi.Input{
		Algorithm: uint32(cipher), Key: key, Nonce: nonce, Data: data, Associated: associated,
	})
}

// Hash computes a digest. The length, 1 to 64, is only for BLAKE3XOF, SHAKE128 and SHAKE256, and
// else 0.
func (e *Engine) Hash(
	ctx context.Context, hash Hash, data []byte, length int,
) ([]byte, error) {
	if length < 0 {
		return nil, &Error{Kind: InvalidInput}
	}
	return e.result(ctx, ffi.Hash, ffi.Input{
		Algorithm: uint32(hash), Number: uint64(length), Data: data,
	})
}

// MAC computes a tag. Compare tags with hmac.Equal.
func (e *Engine) MAC(
	ctx context.Context, mac MAC, key, data []byte,
) ([]byte, error) {
	return e.result(ctx, ffi.MAC, ffi.Input{
		Algorithm: uint32(mac), Key: key, Data: data,
	})
}

// DeriveKey derives a key of length bytes, at most 1024. The salt has at most 64 bytes and info
// 128.
func (e *Engine) DeriveKey(
	ctx context.Context, derivation KeyDerivation, key, salt, info []byte, length int,
) ([]byte, error) {
	if length < 0 {
		return nil, &Error{Kind: InvalidInput}
	}
	return e.result(ctx, ffi.DeriveKey, ffi.Input{
		Algorithm: uint32(derivation), Number: uint64(length), Key: key, Nonce: salt, Info: info,
	})
}

// Sign signs data with a secret key. ECDSA signatures are in DER.
func (e *Engine) Sign(
	ctx context.Context, scheme SignatureScheme, key Key, data []byte,
) ([]byte, error) {
	return e.result(ctx, ffi.Sign, ffi.Input{
		Algorithm: uint32(scheme), DER: key.DER, Key: key.Bytes, Data: data,
	})
}

// Verify verifies a signature with a public key. It returns an error if the signature is wrong.
func (e *Engine) Verify(
	ctx context.Context, scheme SignatureScheme, key Key, data, signature []byte,
) error {
	_, err := e.compute(ctx, ffi.Verify, ffi.Input{
		Algorithm: uint32(scheme), DER: key.DER, Key: key.Bytes, Data: data, Signature: signature,
	})
	return err
}

// ExchangeKey agrees on a secret from the own secret key and the public key of the other side.
// Derive keys from it. For MLKEM768, peer is what the other side encapsulated.
func (e *Engine) ExchangeKey(
	ctx context.Context, exchange KeyExchange, secret, peer []byte,
) ([]byte, error) {
	return e.result(ctx, ffi.ExchangeKey, ffi.Input{
		Algorithm: uint32(exchange), Key: secret, Data: peer,
	})
}

// Seal encrypts data for the owner of a public key.
func (e *Engine) Seal(
	ctx context.Context, suite SealSuite, publicKey, data []byte, binding SealContext,
) ([]byte, error) {
	return e.result(ctx, ffi.Seal, ffi.Input{
		Algorithm: uint32(suite), Key: publicKey, Data: data, Info: binding.Info, Associated: binding.Associated,
	})
}

// Unseal decrypts what Seal gave. If anything was changed, it returns an error.
func (e *Engine) Unseal(
	ctx context.Context, suite SealSuite, secretKey, data []byte, binding SealContext,
) ([]byte, error) {
	return e.result(ctx, ffi.Unseal, ffi.Input{
		Algorithm: uint32(suite), Key: secretKey, Data: data, Info: binding.Info, Associated: binding.Associated,
	})
}

// Compress compresses data. The level 0 is the usual one.
func (e *Engine) Compress(
	ctx context.Context, format Compression, data []byte, level uint8,
) ([]byte, error) {
	return e.result(ctx, ffi.Compress, ffi.Input{
		Algorithm: uint32(format), Number: uint64(level), Data: data,
	})
}

// Decompress decompresses data. It returns an error if the result is longer than most, which is at
// most 64 MiB. 0 means 16 MiB and 100 times the input.
func (e *Engine) Decompress(
	ctx context.Context, format Compression, data []byte, most int,
) ([]byte, error) {
	if most < 0 {
		return nil, &Error{Kind: InvalidInput}
	}
	return e.result(ctx, ffi.Decompress, ffi.Input{
		Algorithm: uint32(format), Number: uint64(most), Data: data,
	})
}

// Checksum computes a checksum. It protects from accidents, not from attackers. The seed is for
// XXHash64 and XXH3.
func (e *Engine) Checksum(
	ctx context.Context, checksum Checksum, data []byte, seed uint64,
) (uint64, error) {
	done, err := e.compute(ctx, ffi.Checksum, ffi.Input{
		Algorithm: uint32(checksum), Number: seed, Data: data,
	})
	return done.Value, err
}
