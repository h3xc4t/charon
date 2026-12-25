// Reads the lines of vectors.txt from the standard input, and compares each result.
#include "charon/charon.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<std::byte>;

template <class T, std::size_t N> struct Names {
    std::array<std::pair<std::string_view, T>, N> all;

    [[nodiscard]] T at(const std::string_view name) const {
        const auto found = std::find_if(
            all.begin(), all.end(), [&](const auto &one) { return one.first == name; });
        if (found == all.end()) {
            static_cast<void>(std::fprintf(stderr, "an algorithm is not listed\n"));
            std::exit(1);
        }
        return found->second;
    }
};

constexpr Names<charon::Cipher, 6> ciphers{{{
    {"AES_128_GCM", charon::Cipher::aes_128_gcm},
    {"AES_256_GCM", charon::Cipher::aes_256_gcm},
    {"CHACHA20_POLY1305", charon::Cipher::chacha20_poly1305},
    {"XCHACHA20_POLY1305", charon::Cipher::xchacha20_poly1305},
    {"AES_128_GCM_SIV", charon::Cipher::aes_128_gcm_siv},
    {"AES_256_GCM_SIV", charon::Cipher::aes_256_gcm_siv},
}}};
constexpr Names<charon::Hash, 13> hashes{{{
    {"SHA_256", charon::Hash::sha_256},
    {"SHA_384", charon::Hash::sha_384},
    {"SHA_512", charon::Hash::sha_512},
    {"SHA3_256", charon::Hash::sha3_256},
    {"SHA3_384", charon::Hash::sha3_384},
    {"SHA3_512", charon::Hash::sha3_512},
    {"BLAKE2B_256", charon::Hash::blake2b_256},
    {"BLAKE2B_512", charon::Hash::blake2b_512},
    {"BLAKE2S_256", charon::Hash::blake2s_256},
    {"BLAKE3", charon::Hash::blake3},
    {"BLAKE3_XOF", charon::Hash::blake3_xof},
    {"SHAKE128", charon::Hash::shake128},
    {"SHAKE256", charon::Hash::shake256},
}}};
constexpr Names<charon::Mac, 8> macs{{{
    {"HMAC_SHA_256", charon::Mac::hmac_sha_256},
    {"HMAC_SHA_384", charon::Mac::hmac_sha_384},
    {"HMAC_SHA_512", charon::Mac::hmac_sha_512},
    {"HMAC_SHA3_256", charon::Mac::hmac_sha3_256},
    {"HMAC_SHA3_512", charon::Mac::hmac_sha3_512},
    {"BLAKE2B_MAC", charon::Mac::blake2b_mac},
    {"BLAKE2S_MAC", charon::Mac::blake2s_mac},
    {"BLAKE3_KEYED", charon::Mac::blake3_keyed},
}}};
constexpr Names<charon::KeyDerivation, 4> derivations{{{
    {"HKDF_SHA_256", charon::KeyDerivation::hkdf_sha_256},
    {"HKDF_SHA_384", charon::KeyDerivation::hkdf_sha_384},
    {"HKDF_SHA_512", charon::KeyDerivation::hkdf_sha_512},
    {"BLAKE3_DERIVE_KEY", charon::KeyDerivation::blake3_derive_key},
}}};
constexpr Names<charon::SignatureScheme, 11> schemes{{{
    {"ED25519", charon::SignatureScheme::ed25519},
    {"ECDSA_P256_SHA_256", charon::SignatureScheme::ecdsa_p256_sha_256},
    {"ECDSA_P256_SHA_384", charon::SignatureScheme::ecdsa_p256_sha_384},
    {"ECDSA_P384_SHA_256", charon::SignatureScheme::ecdsa_p384_sha_256},
    {"ECDSA_P384_SHA_384", charon::SignatureScheme::ecdsa_p384_sha_384},
    {"RSA_PSS_SHA_256", charon::SignatureScheme::rsa_pss_sha_256},
    {"RSA_PSS_SHA_384", charon::SignatureScheme::rsa_pss_sha_384},
    {"RSA_PSS_SHA_512", charon::SignatureScheme::rsa_pss_sha_512},
    {"RSA_PKCS1_SHA_256", charon::SignatureScheme::rsa_pkcs1_sha_256},
    {"RSA_PKCS1_SHA_384", charon::SignatureScheme::rsa_pkcs1_sha_384},
    {"RSA_PKCS1_SHA_512", charon::SignatureScheme::rsa_pkcs1_sha_512},
}}};
constexpr Names<charon::KeyExchange, 4> exchanges{{{
    {"X25519", charon::KeyExchange::x25519},
    {"ECDH_P256", charon::KeyExchange::ecdh_p256},
    {"ECDH_P384", charon::KeyExchange::ecdh_p384},
    {"ML_KEM_768", charon::KeyExchange::ml_kem_768},
}}};
constexpr Names<charon::SealSuite, 5> suites{{{
    {"HPKE_X25519_AES_128_GCM", charon::SealSuite::x25519_aes_128_gcm},
    {"HPKE_X25519_CHACHA20_POLY1305", charon::SealSuite::x25519_chacha20_poly1305},
    {"HPKE_P256_AES_128_GCM", charon::SealSuite::p256_aes_128_gcm},
    {"HPKE_P384_AES_256_GCM", charon::SealSuite::p384_aes_256_gcm},
    {"HPKE_ML_KEM_768_AES_128_GCM", charon::SealSuite::ml_kem_768_aes_128_gcm},
}}};
constexpr Names<charon::Compression, 7> compressions{{{
    {"ZSTD", charon::Compression::zstd},
    {"LZ4_BLOCK", charon::Compression::lz4_block},
    {"LZ4_FRAME", charon::Compression::lz4_frame},
    {"DEFLATE", charon::Compression::deflate},
    {"GZIP", charon::Compression::gzip},
    {"ZLIB", charon::Compression::zlib},
    {"BROTLI", charon::Compression::brotli},
}}};
constexpr Names<charon::Checksum, 5> checksums{{{
    {"CRC32", charon::Checksum::crc32},
    {"CRC32C", charon::Checksum::crc32c},
    {"ADLER32", charon::Checksum::adler32},
    {"XXHASH64", charon::Checksum::xxhash64},
    {"XXH3_64", charon::Checksum::xxh3_64},
}}};

void require(const bool condition, const std::string &line) {
    if (!condition) {
        static_cast<void>(std::fprintf(stderr, "%.90s\n", line.c_str()));
        std::exit(1);
    }
}

Bytes bytes(const std::string &text) {
    Bytes data;
    for (std::size_t at = 0; text != "-" && at < text.size(); at += 2) {
        data.push_back(static_cast<std::byte>(std::stoul(text.substr(at, 2), nullptr, 16)));
    }
    return data;
}

struct Vector {
    std::string function;
    std::string name;
    bool der = false;
    std::uint64_t number = 0;
    Bytes data;
    Bytes key;
    Bytes nonce;
    Bytes associated;
    Bytes info;
    Bytes signature;
    std::string result;

    explicit Vector(const std::string &line) {
        std::istringstream words{line};
        words >> function >> name >> der >> number;
        for (Bytes *const field : {&data, &key, &nonce, &associated, &info, &signature}) {
            std::string word;
            words >> word;
            *field = bytes(word);
        }
        words >> result;
        require(!words.fail(), line);
    }

    [[nodiscard]] charon::Result<charon::Operation>
    start(const charon::Engine &engine, const charon::Tag tag) const {
        const charon::SealContext context{.info = info, .associated = associated};
        const charon::Key full{.bytes = key, .der = der};
        if (function == "encrypt") {
            return engine.encrypt(ciphers.at(name), key, nonce, data, associated, tag);
        }
        if (function == "decrypt") {
            return engine.decrypt(ciphers.at(name), key, nonce, data, associated, tag);
        }
        if (function == "hash") {
            return engine.hash(hashes.at(name), data, number, tag);
        }
        if (function == "mac") {
            return engine.mac(macs.at(name), key, data, tag);
        }
        if (function == "derive_key") {
            return engine.derive_key(derivations.at(name), key, nonce, info, number, tag);
        }
        if (function == "sign") {
            return engine.sign(schemes.at(name), full, data, tag);
        }
        if (function == "verify") {
            return engine.verify(schemes.at(name), full, data, signature, tag);
        }
        if (function == "exchange_key") {
            return engine.exchange_key(exchanges.at(name), key, data, tag);
        }
        if (function == "seal") {
            return engine.seal(suites.at(name), key, data, context, tag);
        }
        if (function == "unseal") {
            return engine.unseal(suites.at(name), key, data, context, tag);
        }
        if (function == "compress") {
            return engine.compress(
                compressions.at(name), data, static_cast<std::uint8_t>(number), tag);
        }
        if (function == "decompress") {
            return engine.decompress(compressions.at(name), data, number, tag);
        }
        require(function == "checksum", function);
        return engine.checksum(checksums.at(name), data, number, tag);
    }
};

void check(const charon::Engine &engine, const std::string &line) {
    const Vector vector{line};
    if (const auto started = vector.start(engine, charon::Tag{7}); !started) {
        require(vector.result == "!", line);
        return;
    }
    const auto done = engine.wait();
    require(done && done->tag() == charon::Tag{7}, line);
    const bool completed = std::holds_alternative<charon::Completed>(done->outcome());
    require(completed == (vector.result != "!"), line);
    if (vector.function == "checksum") {
        require(done->value() == std::stoull(vector.result, nullptr, 16), line);
    } else if (vector.result == "?" || vector.result == "!") {
        require(done->bytes().empty() != completed, line);
    } else {
        require(std::ranges::equal(done->bytes(), bytes(vector.result)), line);
    }
}

} // namespace

int main() {
    const auto engine = charon::Engine::start().value();
    std::size_t checked = 0;
    for (std::string line; std::getline(std::cin, line);) {
        if (!line.starts_with('#')) {
            check(engine, line);
            checked += 1;
        }
    }
    require(checked > 100, "too few vectors");
    return 0;
}
