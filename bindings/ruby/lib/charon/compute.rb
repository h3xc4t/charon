# frozen_string_literal: true

module Charon
  # The algorithms with their numbers in the C API.
  module Algorithms
    CIPHER = %i[
      aes_128_gcm aes_256_gcm chacha20_poly1305 xchacha20_poly1305 aes_128_gcm_siv
      aes_256_gcm_siv
    ].each.with_index(0x101).to_h.freeze

    DIGEST = %i[
      sha_256 sha_384 sha_512 sha3_256 sha3_384 sha3_512 blake2b_256 blake2b_512 blake2s_256
      blake3 blake3_xof shake128 shake256
    ].each.with_index(0x201).to_h.freeze

    MAC = %i[
      hmac_sha_256 hmac_sha_384 hmac_sha_512 hmac_sha3_256 hmac_sha3_512 blake2b_mac
      blake2s_mac blake3_keyed
    ].each.with_index(0x301).to_h.freeze

    DERIVATION = %i[
      hkdf_sha_256 hkdf_sha_384 hkdf_sha_512 blake3_derive_key
    ].each.with_index(0x401).to_h.freeze

    SCHEME = %i[
      ed25519 ecdsa_p256_sha_256 ecdsa_p256_sha_384 ecdsa_p384_sha_256 ecdsa_p384_sha_384
      rsa_pss_sha_256 rsa_pss_sha_384 rsa_pss_sha_512 rsa_pkcs1_sha_256 rsa_pkcs1_sha_384
      rsa_pkcs1_sha_512
    ].each.with_index(0x501).to_h.freeze

    EXCHANGE = %i[
      x25519 ecdh_p256 ecdh_p384 ml_kem_768
    ].each.with_index(0x601).to_h.freeze

    SUITE = %i[
      x25519_aes_128_gcm x25519_chacha20_poly1305 p256_aes_128_gcm p384_aes_256_gcm
      ml_kem_768_aes_128_gcm
    ].each.with_index(0x701).to_h.freeze

    COMPRESSION = %i[
      zstd lz4_block lz4_frame deflate gzip zlib brotli
    ].each.with_index(0x801).to_h.freeze

    CHECKSUM = %i[
      crc32 crc32c adler32 xxhash64 xxh3_64
    ].each.with_index(0x901).to_h.freeze
  end
  private_constant :Algorithms

  # What an engine computes on its workers. The library copies the input at once, and wipes its copies
  # of keys, input and results of cryptography. It cannot wipe the strings of Ruby.
  class Engine
    # Encrypts a string. The value is 16 bytes longer. Never use a nonce twice with one key. It has 12
    # bytes, and 24 for :xchacha20_poly1305. `associated`, at most 64 bytes, is only protected.
    def encrypt(cipher, key, nonce, data, associated: '')
      compute('encrypt', Numbers.of(Algorithms::CIPHER, cipher), data, key, nonce: nonce, associated: associated)
    end

    # Decrypts what `encrypt` gave. If anything was changed, the value raises :invalid_data.
    def decrypt(cipher, key, nonce, data, associated: '')
      compute('decrypt', Numbers.of(Algorithms::CIPHER, cipher), data, key, nonce: nonce, associated: associated)
    end

    # Computes a digest. `size`, 1 to 64 bytes, is only for :blake3_xof, :shake128 and :shake256.
    def digest(function, data, size: 0)
      compute('hash', Numbers.of(Algorithms::DIGEST, function), data, number: size)
    end

    # Computes a tag. Compare tags with `OpenSSL.fixed_length_secure_compare`.
    def mac(function, key, data)
      compute('mac', Numbers.of(Algorithms::MAC, function), data, key)
    end

    # Derives `size` bytes, at most 1024. The salt has at most 64 bytes and `info` 128.
    def derive_key(function, key, size, salt: '', info: '')
      number = Numbers.of(Algorithms::DERIVATION, function)
      compute('derive_key', number, '', key, number: size, nonce: salt, info: info)
    end

    # Signs a string with a secret key. ECDSA signatures are in DER. With `der` the key is a PKCS #8
    # record, which RSA needs, and else as the scheme has it.
    def sign(scheme, key, data, der: false)
      compute('sign', Numbers.of(Algorithms::SCHEME, scheme), data, key, der: der)
    end

    # Verifies a signature with a public key. The value raises if the signature is wrong. With `der` the
    # key is an SPKI record, which RSA needs.
    def verify(scheme, key, data, signature, der: false)
      compute('verify', Numbers.of(Algorithms::SCHEME, scheme), data, key, signature: signature, der: der) { nil }
    end

    # Agrees on a secret from the own secret key and the public key of the other side. Derive keys from
    # it. For :ml_kem_768, `peer` is what the other side encapsulated.
    def exchange_key(exchange, secret, peer)
      compute('exchange_key', Numbers.of(Algorithms::EXCHANGE, exchange), peer, secret)
    end

    # Encrypts a string for the owner of a public key, with HPKE. `info`, at most 128 bytes, and
    # `associated`, at most 64, are only bound to it.
    def seal(suite, public_key, data, info: '', associated: '')
      compute('seal', Numbers.of(Algorithms::SUITE, suite), data, public_key, info: info, associated: associated)
    end

    # Decrypts what `seal` gave, with the same `info` and `associated`. Else the value raises.
    def unseal(suite, secret_key, data, info: '', associated: '')
      compute('unseal', Numbers.of(Algorithms::SUITE, suite), data, secret_key, info: info, associated: associated)
    end

    # Compresses a string. The level 0 is the usual one.
    def compress(format, data, level: 0)
      compute('compress', Numbers.of(Algorithms::COMPRESSION, format), data, number: level)
    end

    # Decompresses a string. The value raises if it is longer than `most`, at most 64 MiB. 0 means 16
    # MiB and 100 times the input.
    def decompress(format, data, most: 0)
      compute('decompress', Numbers.of(Algorithms::COMPRESSION, format), data, number: most)
    end

    # Computes a checksum, an integer. It protects from accidents, not from attackers. The seed is for
    # :xxhash64 and :xxh3_64.
    def checksum(function, data, seed: 0)
      compute('checksum', Numbers.of(Algorithms::CHECKSUM, function), data, number: seed) { |sum| sum }
    end

    private

    # The keywords are number, der, nonce, associated, info and signature.
    def compute(name, algorithm, data, key = '', **rest, &result)
      number = rest.fetch(:number, 0)
      raise Error, :invalid_input unless (0..0xffff_ffff_ffff_ffff).cover?(number)

      parts = [data, key, *%i[nonce associated info signature].map { |part| rest.fetch(part, '') }]
      der = rest.fetch(:der, false)
      give = result || ->(bytes) { bytes || '' }
      start(->(_, _, value) { give.call(value) }) do |native, tag|
        native.compute(name, algorithm, der, number, parts, tag)
      end
    end
  end
end
