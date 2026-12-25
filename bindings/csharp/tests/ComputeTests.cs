using System.Globalization;

namespace Charon.Tests;

[TestClass]
public sealed class ComputeTests
{
    private static readonly Dictionary<string, Cipher> _ciphers = new()
    {
        ["AES_128_GCM"] = Cipher.Aes128Gcm,
        ["AES_256_GCM"] = Cipher.Aes256Gcm,
        ["CHACHA20_POLY1305"] = Cipher.ChaCha20Poly1305,
        ["XCHACHA20_POLY1305"] = Cipher.XChaCha20Poly1305,
        ["AES_128_GCM_SIV"] = Cipher.Aes128GcmSiv,
        ["AES_256_GCM_SIV"] = Cipher.Aes256GcmSiv,
    };

    private static readonly Dictionary<string, Hash> _hashes = new()
    {
        ["SHA_256"] = Hash.Sha256,
        ["SHA_384"] = Hash.Sha384,
        ["SHA_512"] = Hash.Sha512,
        ["SHA3_256"] = Hash.Sha3Bits256,
        ["SHA3_384"] = Hash.Sha3Bits384,
        ["SHA3_512"] = Hash.Sha3Bits512,
        ["BLAKE2B_256"] = Hash.Blake2b256,
        ["BLAKE2B_512"] = Hash.Blake2b512,
        ["BLAKE2S_256"] = Hash.Blake2s256,
        ["BLAKE3"] = Hash.Blake3,
        ["BLAKE3_XOF"] = Hash.Blake3Xof,
        ["SHAKE128"] = Hash.Shake128,
        ["SHAKE256"] = Hash.Shake256,
    };

    private static readonly Dictionary<string, Mac> _macs = new()
    {
        ["HMAC_SHA_256"] = Mac.HmacSha256,
        ["HMAC_SHA_384"] = Mac.HmacSha384,
        ["HMAC_SHA_512"] = Mac.HmacSha512,
        ["HMAC_SHA3_256"] = Mac.HmacSha3Bits256,
        ["HMAC_SHA3_512"] = Mac.HmacSha3Bits512,
        ["BLAKE2B_MAC"] = Mac.Blake2bMac,
        ["BLAKE2S_MAC"] = Mac.Blake2sMac,
        ["BLAKE3_KEYED"] = Mac.Blake3Keyed,
    };

    private static readonly Dictionary<string, KeyDerivation> _derivations = new()
    {
        ["HKDF_SHA_256"] = KeyDerivation.HkdfSha256,
        ["HKDF_SHA_384"] = KeyDerivation.HkdfSha384,
        ["HKDF_SHA_512"] = KeyDerivation.HkdfSha512,
        ["BLAKE3_DERIVE_KEY"] = KeyDerivation.Blake3DeriveKey,
    };

    private static readonly Dictionary<string, SignatureScheme> _schemes = new()
    {
        ["ED25519"] = SignatureScheme.Ed25519,
        ["ECDSA_P256_SHA_256"] = SignatureScheme.EcdsaP256Sha256,
        ["ECDSA_P256_SHA_384"] = SignatureScheme.EcdsaP256Sha384,
        ["ECDSA_P384_SHA_256"] = SignatureScheme.EcdsaP384Sha256,
        ["ECDSA_P384_SHA_384"] = SignatureScheme.EcdsaP384Sha384,
        ["RSA_PSS_SHA_256"] = SignatureScheme.RsaPssSha256,
        ["RSA_PSS_SHA_384"] = SignatureScheme.RsaPssSha384,
        ["RSA_PSS_SHA_512"] = SignatureScheme.RsaPssSha512,
        ["RSA_PKCS1_SHA_256"] = SignatureScheme.RsaPkcs1Sha256,
        ["RSA_PKCS1_SHA_384"] = SignatureScheme.RsaPkcs1Sha384,
        ["RSA_PKCS1_SHA_512"] = SignatureScheme.RsaPkcs1Sha512,
    };

    private static readonly Dictionary<string, KeyExchange> _exchanges = new()
    {
        ["X25519"] = KeyExchange.X25519,
        ["ECDH_P256"] = KeyExchange.EcdhP256,
        ["ECDH_P384"] = KeyExchange.EcdhP384,
        ["ML_KEM_768"] = KeyExchange.MlKem768,
    };

    private static readonly Dictionary<string, SealSuite> _suites = new()
    {
        ["HPKE_X25519_AES_128_GCM"] = SealSuite.X25519Aes128Gcm,
        ["HPKE_X25519_CHACHA20_POLY1305"] = SealSuite.X25519ChaCha20Poly1305,
        ["HPKE_P256_AES_128_GCM"] = SealSuite.P256Aes128Gcm,
        ["HPKE_P384_AES_256_GCM"] = SealSuite.P384Aes256Gcm,
        ["HPKE_ML_KEM_768_AES_128_GCM"] = SealSuite.MlKem768Aes128Gcm,
    };

    private static readonly Dictionary<string, CompressionFormat> _formats = new()
    {
        ["ZSTD"] = CompressionFormat.Zstd,
        ["LZ4_BLOCK"] = CompressionFormat.Lz4Block,
        ["LZ4_FRAME"] = CompressionFormat.Lz4Frame,
        ["DEFLATE"] = CompressionFormat.Deflate,
        ["GZIP"] = CompressionFormat.Gzip,
        ["ZLIB"] = CompressionFormat.Zlib,
        ["BROTLI"] = CompressionFormat.Brotli,
    };

    private static readonly Dictionary<string, Checksum> _checksums = new()
    {
        ["CRC32"] = Checksum.Crc32,
        ["CRC32C"] = Checksum.Crc32C,
        ["ADLER32"] = Checksum.Adler32,
        ["XXHASH64"] = Checksum.XxHash64,
        ["XXH3_64"] = Checksum.Xxh3,
    };

    public required TestContext TestContext { get; init; }

    private static byte[] Bytes(string text) => text == "-" ? [] : Convert.FromHexString(text);

    [TestMethod]
    [Timeout(60_000, CooperativeCancellation = true)]
    public async Task ComputationsGiveTheResultsOfOtherImplementations()
    {
        CancellationToken token = TestContext.CancellationToken;
        string[] lines = await File.ReadAllLinesAsync("vectors.txt", token);
        string[] vectors = [.. lines.Where(line => line is not ['#', ..])];
        Assert.IsGreaterThan(100, vectors.Length);
        await using Engine engine = new();
        foreach (string line in vectors)
        {
            string[] words = line.Split(' ');
            string wanted = words[^1];
            string label = $"{words[0]} {words[1]}";
            if (wanted == "!")
            {
                _ = await Assert.ThrowsExactlyAsync<CharonException>(
                    () => ComputeAsync(engine, words, token), label);
                continue;
            }

            byte[] result = await ComputeAsync(engine, words, token);
            if (wanted == "?")
            {
                Assert.IsNotEmpty(result, label);
            }
            else
            {
                CollectionAssert.AreEqual(Bytes(wanted), result, label);
            }
        }
    }

    // A checksum gives its bytes, the highest first, as in the file.
    private static async Task<byte[]> ComputeAsync(
        Engine engine, string[] words, CancellationToken token)
    {
        string name = words[1];
        bool der = words[2] == "1";
        ulong number = ulong.Parse(words[3], CultureInfo.InvariantCulture);
        byte[] data = Bytes(words[4]);
        byte[] key = Bytes(words[5]);
        byte[] nonce = Bytes(words[6]);
        byte[] associated = Bytes(words[7]);
        byte[] info = Bytes(words[8]);
        byte[] signature = Bytes(words[9]);
        switch (words[0])
        {
            case "encrypt":
                return await engine.EncryptAsync(_ciphers[name], key, nonce, data, associated, token);
            case "decrypt":
                return await engine.DecryptAsync(_ciphers[name], key, nonce, data, associated, token);
            case "hash":
                return await engine.HashAsync(_hashes[name], data, (int)number, token);
            case "mac":
                return await engine.MacAsync(_macs[name], key, data, token);
            case "derive_key":
                return await engine.DeriveKeyAsync(
                    _derivations[name], key, (int)number, nonce, info, token);
            case "sign":
                return await engine.SignAsync(_schemes[name], key, data, der, token);
            case "verify":
                await engine.VerifyAsync(_schemes[name], key, data, signature, der, token);
                return [];
            case "exchange_key":
                return await engine.ExchangeKeyAsync(_exchanges[name], key, data, token);
            case "seal":
                return await engine.SealAsync(_suites[name], key, data, info, associated, token);
            case "unseal":
                return await engine.UnsealAsync(_suites[name], key, data, info, associated, token);
            case "compress":
                return await engine.CompressAsync(_formats[name], data, (byte)number, token);
            case "decompress":
                return await engine.DecompressAsync(_formats[name], data, (int)number, token);
            default:
                ulong sum = await engine.ChecksumAsync(_checksums[name], data, number, token);
                return Convert.FromHexString(sum.ToString("X16", CultureInfo.InvariantCulture));
        }
    }
}
