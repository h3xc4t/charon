/** Cryptography, compression and checksums. */

import { invalid } from "./errors.ts";
import { numbered } from "./files.ts";
import type { Completion, ComputeArguments, NativeEngine } from "./native.ts";
import { type OperationOptions, run, whole } from "./run.ts";

const CIPHERS = {
  "aes-128-gcm": 0x101,
  "aes-256-gcm": 0x102,
  "chacha20-poly1305": 0x103,
  "xchacha20-poly1305": 0x104,
  "aes-128-gcm-siv": 0x105,
  "aes-256-gcm-siv": 0x106,
} as const;
const HASHES = {
  "sha-256": 0x201,
  "sha-384": 0x202,
  "sha-512": 0x203,
  "sha3-256": 0x204,
  "sha3-384": 0x205,
  "sha3-512": 0x206,
  "blake2b-256": 0x207,
  "blake2b-512": 0x208,
  "blake2s-256": 0x209,
  blake3: 0x20a,
  "blake3-xof": 0x20b,
  shake128: 0x20c,
  shake256: 0x20d,
} as const;
const MACS = {
  "hmac-sha-256": 0x301,
  "hmac-sha-384": 0x302,
  "hmac-sha-512": 0x303,
  "hmac-sha3-256": 0x304,
  "hmac-sha3-512": 0x305,
  "blake2b-mac": 0x306,
  "blake2s-mac": 0x307,
  "blake3-keyed": 0x308,
} as const;
const DERIVATIONS = {
  "hkdf-sha-256": 0x401,
  "hkdf-sha-384": 0x402,
  "hkdf-sha-512": 0x403,
  "blake3-derive-key": 0x404,
} as const;
const SCHEMES = {
  ed25519: 0x501,
  "ecdsa-p256-sha-256": 0x502,
  "ecdsa-p256-sha-384": 0x503,
  "ecdsa-p384-sha-256": 0x504,
  "ecdsa-p384-sha-384": 0x505,
  "rsa-pss-sha-256": 0x506,
  "rsa-pss-sha-384": 0x507,
  "rsa-pss-sha-512": 0x508,
  "rsa-pkcs1-sha-256": 0x509,
  "rsa-pkcs1-sha-384": 0x50a,
  "rsa-pkcs1-sha-512": 0x50b,
} as const;
const EXCHANGES = {
  x25519: 0x601,
  "ecdh-p256": 0x602,
  "ecdh-p384": 0x603,
  "ml-kem-768": 0x604,
} as const;
const SUITES = {
  "x25519-aes-128-gcm": 0x701,
  "x25519-chacha20-poly1305": 0x702,
  "p256-aes-128-gcm": 0x703,
  "p384-aes-256-gcm": 0x704,
  "ml-kem-768-aes-128-gcm": 0x705,
} as const;
const COMPRESSIONS = {
  zstd: 0x801,
  "lz4-block": 0x802,
  "lz4-frame": 0x803,
  deflate: 0x804,
  gzip: 0x805,
  zlib: 0x806,
  brotli: 0x807,
} as const;
const CHECKSUMS = {
  crc32: 0x901,
  crc32c: 0x902,
  adler32: 0x903,
  xxhash64: 0x904,
  "xxh3-64": 0x905,
} as const;
const NOTHING = new Uint8Array();

export type Cipher = keyof typeof CIPHERS;
export type Hash = keyof typeof HASHES;
export type Mac = keyof typeof MACS;
export type KeyDerivation = keyof typeof DERIVATIONS;
export type SignatureScheme = keyof typeof SCHEMES;
export type KeyExchange = keyof typeof EXCHANGES;
export type SealSuite = keyof typeof SUITES;
export type Compression = keyof typeof COMPRESSIONS;
export type Checksum = keyof typeof CHECKSUMS;

export interface AssociatedOptions extends OperationOptions {
  /** At most 64 bytes that are only protected. */
  readonly associated?: Uint8Array;
}

export interface HashOptions extends OperationOptions {
  /** 1 to 64 bytes, only for "blake3-xof", "shake128" and "shake256", which need it. */
  readonly size?: number;
}

export interface DeriveOptions extends OperationOptions {
  /** At most 64 bytes. */
  readonly salt?: Uint8Array;
  /** What the key is for, at most 128 bytes. */
  readonly info?: Uint8Array;
}

export interface KeyOptions extends OperationOptions {
  /**
   * The key is a DER record, PKCS #8 for a secret key and SPKI for a public one, and not as the
   * scheme has it. RSA needs one.
   */
  readonly der?: boolean;
}

/** Both sides must give the same. */
export interface SealOptions extends AssociatedOptions {
  /** What the message is for, at most 128 bytes. */
  readonly info?: Uint8Array;
}

export interface CompressOptions extends OperationOptions {
  /** Without it, the usual one. */
  readonly level?: number;
}

export interface DecompressOptions extends OperationOptions {
  /** The most bytes, up to 64 MiB. Without it 16 MiB and 100 times the input. */
  readonly most?: number;
}

export interface ChecksumOptions extends OperationOptions {
  /** For "xxhash64" and "xxh3-64". */
  readonly seed?: bigint;
}

function size(value = 0): bigint {
  return BigInt(whole(value, Number.MAX_SAFE_INTEGER));
}

function seed(value = 0n): bigint {
  if (BigInt.asUintN(64, value) !== value) throw invalid();
  return value;
}

function associated(options: AssociatedOptions): { associated: Uint8Array } {
  return { associated: options.associated ?? NOTHING };
}

/**
 * What an engine computes on its workers. The library copies the input at once, and wipes its
 * copies of keys, input and results of cryptography. It cannot wipe the arrays of JavaScript.
 */
export class Computing {
  readonly #native: NativeEngine;

  /** @internal */
  constructor(native: NativeEngine) {
    this.#native = native;
  }

  /** Encrypts data. The result is 16 bytes longer. Never use a nonce twice with one key. It has 12
   * bytes, and 24 for "xchacha20-poly1305". */
  async encrypt(
    cipher: Cipher,
    key: Uint8Array,
    nonce: Uint8Array,
    data: Uint8Array,
    options: AssociatedOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "encrypt", numbered(CIPHERS, cipher), {
          key,
          nonce,
          data,
          ...associated(options),
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Decrypts what `encrypt` gave. If anything was changed, it fails with "InvalidData". */
  async decrypt(
    cipher: Cipher,
    key: Uint8Array,
    nonce: Uint8Array,
    data: Uint8Array,
    options: AssociatedOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "decrypt", numbered(CIPHERS, cipher), {
          key,
          nonce,
          data,
          ...associated(options),
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Computes a digest. */
  async hash(
    hash: Hash,
    data: Uint8Array,
    options: HashOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "hash", numbered(HASHES, hash), {
          data,
          number: size(options.size),
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Computes a tag. Compare tags with `timingSafeEqual` of `node:crypto`. */
  async mac(
    mac: Mac,
    key: Uint8Array,
    data: Uint8Array,
    options: OperationOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (await this.#compute(options, "mac", numbered(MACS, mac), { key, data })).data ??
      new Uint8Array()
    );
  }

  /** Derives `length` bytes, at most 1024. */
  async deriveKey(
    derivation: KeyDerivation,
    key: Uint8Array,
    length: number,
    options: DeriveOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "derive_key", numbered(DERIVATIONS, derivation), {
          key,
          number: size(length),
          nonce: options.salt ?? NOTHING,
          info: options.info ?? NOTHING,
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Signs data with a secret key. ECDSA signatures are in DER. */
  async sign(
    scheme: SignatureScheme,
    key: Uint8Array,
    data: Uint8Array,
    options: KeyOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "sign", numbered(SCHEMES, scheme), {
          key,
          data,
          der: options.der === true,
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Verifies a signature with a public key. It rejects if the signature is wrong. */
  async verify(
    scheme: SignatureScheme,
    key: Uint8Array,
    data: Uint8Array,
    signature: Uint8Array,
    options: KeyOptions = {},
  ): Promise<void> {
    await this.#compute(options, "verify", numbered(SCHEMES, scheme), {
      key,
      data,
      signature,
      der: options.der === true,
    });
  }

  /** Agrees on a secret from the own secret key and the public key of the other side. Derive keys
   * from it. For "ml-kem-768", `peer` is what the other side encapsulated. */
  async exchangeKey(
    exchange: KeyExchange,
    secret: Uint8Array,
    peer: Uint8Array,
    options: OperationOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "exchange_key", numbered(EXCHANGES, exchange), {
          key: secret,
          data: peer,
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Encrypts data for the owner of a public key, with HPKE. */
  async seal(
    suite: SealSuite,
    publicKey: Uint8Array,
    data: Uint8Array,
    options: SealOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "seal", numbered(SUITES, suite), {
          key: publicKey,
          data,
          info: options.info ?? NOTHING,
          ...associated(options),
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Decrypts what `seal` gave, with the same options. If anything was changed, it rejects. */
  async unseal(
    suite: SealSuite,
    secretKey: Uint8Array,
    data: Uint8Array,
    options: SealOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "unseal", numbered(SUITES, suite), {
          key: secretKey,
          data,
          info: options.info ?? NOTHING,
          ...associated(options),
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Compresses data. */
  async compress(
    format: Compression,
    data: Uint8Array,
    options: CompressOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "compress", numbered(COMPRESSIONS, format), {
          data,
          number: size(options.level),
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Decompresses data. It rejects if the result is too long. */
  async decompress(
    format: Compression,
    data: Uint8Array,
    options: DecompressOptions = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (
      (
        await this.#compute(options, "decompress", numbered(COMPRESSIONS, format), {
          data,
          number: size(options.most),
        })
      ).data ?? new Uint8Array()
    );
  }

  /** Computes a checksum. It protects from accidents, not from attackers. */
  async checksum(
    checksum: Checksum,
    data: Uint8Array,
    options: ChecksumOptions = {},
  ): Promise<bigint> {
    return (
      (
        await this.#compute(options, "checksum", numbered(CHECKSUMS, checksum), {
          data,
          number: seed(options.seed),
        })
      ).value ?? 0n
    );
  }

  async #compute(
    options: OperationOptions,
    name: string,
    algorithm: number,
    input: ComputeArguments,
  ): Promise<Completion> {
    return run(this.#native, options.signal, () => this.#native.compute(name, algorithm, input));
  }
}
