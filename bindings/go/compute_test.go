package charon_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"

	charon "github.com/h3xc4t/charon/bindings/go"
)

//nolint:gochecknoglobals // Only read.
var (
	ciphers = map[string]charon.Cipher{
		"AES_128_GCM":        charon.AES128GCM,
		"AES_256_GCM":        charon.AES256GCM,
		"CHACHA20_POLY1305":  charon.ChaCha20Poly1305,
		"XCHACHA20_POLY1305": charon.XChaCha20Poly1305,
		"AES_128_GCM_SIV":    charon.AES128GCMSIV,
		"AES_256_GCM_SIV":    charon.AES256GCMSIV,
	}
	hashes = map[string]charon.Hash{
		"SHA_256":     charon.SHA256,
		"SHA_384":     charon.SHA384,
		"SHA_512":     charon.SHA512,
		"SHA3_256":    charon.SHA3_256,
		"SHA3_384":    charon.SHA3_384,
		"SHA3_512":    charon.SHA3_512,
		"BLAKE2B_256": charon.BLAKE2b256,
		"BLAKE2B_512": charon.BLAKE2b512,
		"BLAKE2S_256": charon.BLAKE2s256,
		"BLAKE3":      charon.BLAKE3,
		"BLAKE3_XOF":  charon.BLAKE3XOF,
		"SHAKE128":    charon.SHAKE128,
		"SHAKE256":    charon.SHAKE256,
	}
	macs = map[string]charon.MAC{
		"HMAC_SHA_256":  charon.HMACSHA256,
		"HMAC_SHA_384":  charon.HMACSHA384,
		"HMAC_SHA_512":  charon.HMACSHA512,
		"HMAC_SHA3_256": charon.HMACSHA3_256,
		"HMAC_SHA3_512": charon.HMACSHA3_512,
		"BLAKE2B_MAC":   charon.BLAKE2bMAC,
		"BLAKE2S_MAC":   charon.BLAKE2sMAC,
		"BLAKE3_KEYED":  charon.BLAKE3Keyed,
	}
	derivations = map[string]charon.KeyDerivation{
		"HKDF_SHA_256":      charon.HKDFSHA256,
		"HKDF_SHA_384":      charon.HKDFSHA384,
		"HKDF_SHA_512":      charon.HKDFSHA512,
		"BLAKE3_DERIVE_KEY": charon.BLAKE3DeriveKey,
	}
	schemes = map[string]charon.SignatureScheme{
		"ED25519":            charon.Ed25519,
		"ECDSA_P256_SHA_256": charon.ECDSAP256SHA256,
		"ECDSA_P256_SHA_384": charon.ECDSAP256SHA384,
		"ECDSA_P384_SHA_256": charon.ECDSAP384SHA256,
		"ECDSA_P384_SHA_384": charon.ECDSAP384SHA384,
		"RSA_PSS_SHA_256":    charon.RSAPSSSHA256,
		"RSA_PSS_SHA_384":    charon.RSAPSSSHA384,
		"RSA_PSS_SHA_512":    charon.RSAPSSSHA512,
		"RSA_PKCS1_SHA_256":  charon.RSAPKCS1SHA256,
		"RSA_PKCS1_SHA_384":  charon.RSAPKCS1SHA384,
		"RSA_PKCS1_SHA_512":  charon.RSAPKCS1SHA512,
	}
	exchanges = map[string]charon.KeyExchange{
		"X25519":     charon.X25519,
		"ECDH_P256":  charon.ECDHP256,
		"ECDH_P384":  charon.ECDHP384,
		"ML_KEM_768": charon.MLKEM768,
	}
	suites = map[string]charon.SealSuite{
		"HPKE_X25519_AES_128_GCM":       charon.SealX25519AES128GCM,
		"HPKE_X25519_CHACHA20_POLY1305": charon.SealX25519ChaCha20Poly1305,
		"HPKE_P256_AES_128_GCM":         charon.SealP256AES128GCM,
		"HPKE_P384_AES_256_GCM":         charon.SealP384AES256GCM,
		"HPKE_ML_KEM_768_AES_128_GCM":   charon.SealMLKEM768AES128GCM,
	}
	formats = map[string]charon.Compression{
		"ZSTD":      charon.Zstd,
		"LZ4_BLOCK": charon.LZ4Block,
		"LZ4_FRAME": charon.LZ4Frame,
		"DEFLATE":   charon.Deflate,
		"GZIP":      charon.Gzip,
		"ZLIB":      charon.Zlib,
		"BROTLI":    charon.Brotli,
	}
	checksums = map[string]charon.Checksum{
		"CRC32":    charon.CRC32,
		"CRC32C":   charon.CRC32C,
		"ADLER32":  charon.Adler32,
		"XXHASH64": charon.XXHash64,
		"XXH3_64":  charon.XXH3,
	}
)

// lookup returns the algorithm, which must be listed.
func lookup[T any](t *testing.T, all map[string]T, name string) T {
	t.Helper()
	found, ok := all[name]
	if !ok {
		t.Fatal("not listed: ", name)
	}
	return found
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	if text == "-" {
		return nil
	}
	data, err := hex.DecodeString(text)
	want(t, err, nil)
	return data
}

// compute runs the line. A checksum gives its bytes, the highest first.
//
//nolint:gosec,wrapcheck // The numbers are small, and the error is only looked at.
func compute(ctx context.Context, t *testing.T, engine *charon.Engine, words []string) ([]byte, error) {
	t.Helper()
	name := words[1]
	number, err := strconv.ParseUint(words[3], 10, 64)
	want(t, err, nil)
	data, secret, nonce := unhex(t, words[4]), unhex(t, words[5]), unhex(t, words[6])
	associated, info, signature := unhex(t, words[7]), unhex(t, words[8]), unhex(t, words[9])
	key := charon.Key{Bytes: secret, DER: words[2] == "1"}
	binding := charon.SealContext{Info: info, Associated: associated}
	switch words[0] {
	case "encrypt":
		return engine.Encrypt(ctx, lookup(t, ciphers, name), secret, nonce, data, associated)
	case "decrypt":
		return engine.Decrypt(ctx, lookup(t, ciphers, name), secret, nonce, data, associated)
	case "hash":
		return engine.Hash(ctx, lookup(t, hashes, name), data, int(number))
	case "mac":
		return engine.MAC(ctx, lookup(t, macs, name), secret, data)
	case "derive_key":
		return engine.DeriveKey(ctx, lookup(t, derivations, name), secret, nonce, info, int(number))
	case "sign":
		return engine.Sign(ctx, lookup(t, schemes, name), key, data)
	case "verify":
		return nil, engine.Verify(ctx, lookup(t, schemes, name), key, data, signature)
	case "exchange_key":
		return engine.ExchangeKey(ctx, lookup(t, exchanges, name), secret, data)
	case "seal":
		return engine.Seal(ctx, lookup(t, suites, name), secret, data, binding)
	case "unseal":
		return engine.Unseal(ctx, lookup(t, suites, name), secret, data, binding)
	case "compress":
		return engine.Compress(ctx, lookup(t, formats, name), data, uint8(number))
	case "decompress":
		return engine.Decompress(ctx, lookup(t, formats, name), data, int(number))
	case "checksum":
		sum, err := engine.Checksum(ctx, lookup(t, checksums, name), data, number)
		return binary.BigEndian.AppendUint64(nil, sum), err
	}
	t.Fatal("no function ", words[0])
	return nil, nil
}

func TestVectors(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	list, err := os.ReadFile("../c/tests/vectors.txt")
	want(t, err, nil)
	checked := 0
	for line := range strings.Lines(string(list)) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		checked++
		words := strings.Fields(line)
		wanted := words[len(words)-1]
		result, err := compute(t.Context(), t, engine, words)
		switch {
		case wanted == "!":
			if err == nil {
				t.Error("no error: ", words[:2])
			}
		case err != nil:
			t.Error(words[:2], err)
		case wanted == "?":
			if len(result) == 0 {
				t.Error("no result: ", words[:2])
			}
		case !bytes.Equal(result, unhex(t, wanted)):
			t.Error("wrong result: ", words[:2])
		}
	}
	if checked <= 100 {
		t.Fatal("too few vectors: ", checked)
	}
}
