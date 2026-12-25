using Charon.Interop;

namespace Charon;

/// <content>
/// The computations of an engine, which run on its workers. The library copies the input at once, and
/// wipes its copies of keys, input and results of cryptography. It cannot wipe arrays of .NET.
/// </content>
public sealed partial class Engine
{
    /// <summary>
    /// Encrypts data. The result is 16 bytes longer. Never use a nonce twice with one key. It has
    /// 12 bytes, and 24 for <see cref="Cipher.XChaCha20Poly1305"/>. What is only protected has at
    /// most 64.
    /// </summary>
    public Task<byte[]> EncryptAsync(
        Cipher cipher,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> nonce,
        ReadOnlyMemory<byte> data,
        ReadOnlyMemory<byte> associated = default,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Encrypt,
            new Input
            {
                Algorithm = (uint)cipher,
                Key = key,
                Nonce = nonce,
                Data = data,
                Associated = associated,
            },
            cancellationToken);
    }

    /// <summary>
    /// Decrypts what <see cref="EncryptAsync"/> gave. If anything was changed, it fails with <see
    /// cref="ErrorKind.InvalidData"/>.
    /// </summary>
    public Task<byte[]> DecryptAsync(
        Cipher cipher,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> nonce,
        ReadOnlyMemory<byte> data,
        ReadOnlyMemory<byte> associated = default,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Decrypt,
            new Input
            {
                Algorithm = (uint)cipher,
                Key = key,
                Nonce = nonce,
                Data = data,
                Associated = associated,
            },
            cancellationToken);
    }

    /// <summary>
    /// Computes a digest. The length, 1 to 64, is only for <see cref="Hash.Blake3Xof"/>, <see
    /// cref="Hash.Shake128"/> and <see cref="Hash.Shake256"/>.
    /// </summary>
    public Task<byte[]> HashAsync(
        Hash hash,
        ReadOnlyMemory<byte> data,
        int length = 0,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Hash,
            new Input
            {
                Algorithm = (uint)hash,
                Number = Whole(length),
                Data = data,
            },
            cancellationToken);
    }

    /// <summary>
    /// Computes a tag. Compare tags with <c>CryptographicOperations.FixedTimeEquals</c>.
    /// </summary>
    public Task<byte[]> MacAsync(
        Mac mac,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> data,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Mac,
            new Input
            {
                Algorithm = (uint)mac,
                Key = key,
                Data = data,
            },
            cancellationToken);
    }

    /// <summary>
    /// Derives a key, of at most 1024 bytes. The salt has at most 64 bytes and the info 128.
    /// </summary>
    public Task<byte[]> DeriveKeyAsync(
        KeyDerivation derivation,
        ReadOnlyMemory<byte> key,
        int length,
        ReadOnlyMemory<byte> salt = default,
        ReadOnlyMemory<byte> info = default,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.DeriveKey,
            new Input
            {
                Algorithm = (uint)derivation,
                Number = Whole(length),
                Key = key,
                Nonce = salt,
                Info = info,
            },
            cancellationToken);
    }

    /// <summary>
    /// Signs data with a secret key. ECDSA signatures are in DER. With <c>der</c> the key is a
    /// PKCS #8 record, which RSA needs, and else as the scheme has it.
    /// </summary>
    public Task<byte[]> SignAsync(
        SignatureScheme scheme,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> data,
        bool der = false,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Sign,
            new Input
            {
                Algorithm = (uint)scheme,
                Der = der,
                Key = key,
                Data = data,
            },
            cancellationToken);
    }

    /// <summary>
    /// Verifies a signature with a public key. The task fails if the signature is wrong. With
    /// <c>der</c> the key is an SPKI record, which RSA needs.
    /// </summary>
    public Task VerifyAsync(
        SignatureScheme scheme,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> data,
        ReadOnlyMemory<byte> signature,
        bool der = false,
        CancellationToken cancellationToken = default)
    {
        return ComputeAsync(
            Native.Verify,
            new Input
            {
                Algorithm = (uint)scheme,
                Der = der,
                Key = key,
                Data = data,
                Signature = signature,
            },
            cancellationToken);
    }

    /// <summary>
    /// Agrees on a secret from the own secret key and the public key of the other side. Derive
    /// keys from it. For <see cref="KeyExchange.MlKem768"/>, the peer is what the other side
    /// encapsulated.
    /// </summary>
    public Task<byte[]> ExchangeKeyAsync(
        KeyExchange exchange,
        ReadOnlyMemory<byte> secret,
        ReadOnlyMemory<byte> peer,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.ExchangeKey,
            new Input
            {
                Algorithm = (uint)exchange,
                Key = secret,
                Data = peer,
            },
            cancellationToken);
    }

    /// <summary>
    /// Encrypts data for the owner of a public key. The info, at most 128 bytes, and the
    /// associated bytes, at most 64, are only bound to it.
    /// </summary>
    public Task<byte[]> SealAsync(
        SealSuite suite,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte> data,
        ReadOnlyMemory<byte> info = default,
        ReadOnlyMemory<byte> associated = default,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Seal,
            new Input
            {
                Algorithm = (uint)suite,
                Key = publicKey,
                Data = data,
                Info = info,
                Associated = associated,
            },
            cancellationToken);
    }

    /// <summary>
    /// Decrypts what <see cref="SealAsync"/> gave, with the same info and associated bytes. If
    /// anything was changed, it fails.
    /// </summary>
    public Task<byte[]> UnsealAsync(
        SealSuite suite,
        ReadOnlyMemory<byte> secretKey,
        ReadOnlyMemory<byte> data,
        ReadOnlyMemory<byte> info = default,
        ReadOnlyMemory<byte> associated = default,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Unseal,
            new Input
            {
                Algorithm = (uint)suite,
                Key = secretKey,
                Data = data,
                Info = info,
                Associated = associated,
            },
            cancellationToken);
    }

    /// <summary>
    /// Compresses data. The level 0 is the usual one.
    /// </summary>
    public Task<byte[]> CompressAsync(
        CompressionFormat format,
        ReadOnlyMemory<byte> data,
        byte level = 0,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Compress,
            new Input
            {
                Algorithm = (uint)format,
                Number = level,
                Data = data,
            },
            cancellationToken);
    }

    /// <summary>
    /// Decompresses data. It fails if the result is longer than <c>most</c>, which is at most 64
    /// MiB. 0 means 16 MiB and 100 times the input.
    /// </summary>
    public Task<byte[]> DecompressAsync(
        CompressionFormat format,
        ReadOnlyMemory<byte> data,
        int most = 0,
        CancellationToken cancellationToken = default)
    {
        return ResultAsync(
            Native.Decompress,
            new Input
            {
                Algorithm = (uint)format,
                Number = Whole(most),
                Data = data,
            },
            cancellationToken);
    }

    /// <summary>
    /// Computes a checksum. It protects from accidents, not from attackers. The seed is for <see
    /// cref="Checksum.XxHash64"/> and <see cref="Checksum.Xxh3"/>.
    /// </summary>
    public async Task<ulong> ChecksumAsync(
        Checksum checksum,
        ReadOnlyMemory<byte> data,
        ulong seed = 0,
        CancellationToken cancellationToken = default)
    {
        Ended ended = await ComputeAsync(
            Native.Checksum,
            new Input
            {
                Algorithm = (uint)checksum,
                Number = seed,
                Data = data,
            },
            cancellationToken).ConfigureAwait(false);
        return ended.Value;
    }

    internal static ulong Whole(int value)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(value);
        return (ulong)value;
    }

    private async Task<byte[]> ResultAsync(
        ComputeFunction function, Input input, CancellationToken cancellationToken)
    {
        Ended ended =
            await ComputeAsync(function, input, cancellationToken).ConfigureAwait(false);
        return ended.Data;
    }

    private Task<Ended> ComputeAsync(
        ComputeFunction function, Input input, CancellationToken cancellationToken)
    {
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Compute(function, engine, input, tag, out operation),
            cancellationToken);
    }
}
