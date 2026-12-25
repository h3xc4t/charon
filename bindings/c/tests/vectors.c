/* Reads the lines of vectors.txt from the standard input, and compares each result. */
#include "charon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef charon_error
function(const charon_engine *engine, const charon_input *input, uint64_t tag, uint64_t *operation);

typedef struct {
    const char *name;
    function *start;
} named_function;

typedef struct {
    const char *name;
    uint32_t number;
} named_algorithm;

#define FUNCTION(name) {#name, charon_##name}
#define ALGORITHM(name) {#name, CHARON_##name}

static const named_function FUNCTIONS[] = {
    FUNCTION(encrypt),
    FUNCTION(decrypt),
    FUNCTION(hash),
    FUNCTION(mac),
    FUNCTION(derive_key),
    FUNCTION(sign),
    FUNCTION(verify),
    FUNCTION(exchange_key),
    FUNCTION(seal),
    FUNCTION(unseal),
    FUNCTION(compress),
    FUNCTION(decompress),
    FUNCTION(checksum),
};

static const named_algorithm ALGORITHMS[] = {
    ALGORITHM(AES_128_GCM),
    ALGORITHM(AES_256_GCM),
    ALGORITHM(CHACHA20_POLY1305),
    ALGORITHM(XCHACHA20_POLY1305),
    ALGORITHM(AES_128_GCM_SIV),
    ALGORITHM(AES_256_GCM_SIV),
    ALGORITHM(SHA_256),
    ALGORITHM(SHA_384),
    ALGORITHM(SHA_512),
    ALGORITHM(SHA3_256),
    ALGORITHM(SHA3_384),
    ALGORITHM(SHA3_512),
    ALGORITHM(BLAKE2B_256),
    ALGORITHM(BLAKE2B_512),
    ALGORITHM(BLAKE2S_256),
    ALGORITHM(BLAKE3),
    ALGORITHM(BLAKE3_XOF),
    ALGORITHM(SHAKE128),
    ALGORITHM(SHAKE256),
    ALGORITHM(HMAC_SHA_256),
    ALGORITHM(HMAC_SHA_384),
    ALGORITHM(HMAC_SHA_512),
    ALGORITHM(HMAC_SHA3_256),
    ALGORITHM(HMAC_SHA3_512),
    ALGORITHM(BLAKE2B_MAC),
    ALGORITHM(BLAKE2S_MAC),
    ALGORITHM(BLAKE3_KEYED),
    ALGORITHM(HKDF_SHA_256),
    ALGORITHM(HKDF_SHA_384),
    ALGORITHM(HKDF_SHA_512),
    ALGORITHM(BLAKE3_DERIVE_KEY),
    ALGORITHM(ED25519),
    ALGORITHM(ECDSA_P256_SHA_256),
    ALGORITHM(ECDSA_P256_SHA_384),
    ALGORITHM(ECDSA_P384_SHA_256),
    ALGORITHM(ECDSA_P384_SHA_384),
    ALGORITHM(RSA_PSS_SHA_256),
    ALGORITHM(RSA_PKCS1_SHA_256),
    ALGORITHM(RSA_PSS_SHA_384),
    ALGORITHM(RSA_PKCS1_SHA_384),
    ALGORITHM(RSA_PSS_SHA_512),
    ALGORITHM(RSA_PKCS1_SHA_512),
    ALGORITHM(X25519),
    ALGORITHM(ECDH_P256),
    ALGORITHM(ECDH_P384),
    ALGORITHM(ML_KEM_768),
    ALGORITHM(HPKE_X25519_AES_128_GCM),
    ALGORITHM(HPKE_X25519_CHACHA20_POLY1305),
    ALGORITHM(HPKE_P256_AES_128_GCM),
    ALGORITHM(HPKE_P384_AES_256_GCM),
    ALGORITHM(HPKE_ML_KEM_768_AES_128_GCM),
    ALGORITHM(ZSTD),
    ALGORITHM(LZ4_BLOCK),
    ALGORITHM(LZ4_FRAME),
    ALGORITHM(DEFLATE),
    ALGORITHM(GZIP),
    ALGORITHM(ZLIB),
    ALGORITHM(BROTLI),
    ALGORITHM(CRC32),
    ALGORITHM(CRC32C),
    ALGORITHM(ADLER32),
    ALGORITHM(XXHASH64),
    ALGORITHM(XXH3_64),
};

static size_t line_number = 0;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            (void)fprintf(stderr, "line %zu: %s\n", line_number, #condition);                      \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

static function *start_of(const char *const name) {
    for (size_t at = 0; at < sizeof FUNCTIONS / sizeof *FUNCTIONS; at += 1) {
        if (strcmp(FUNCTIONS[at].name, name) == 0) {
            return FUNCTIONS[at].start;
        }
    }
    (void)fprintf(stderr, "line %zu: no function %s\n", line_number, name);
    exit(1);
}

static uint32_t algorithm_of(const char *const name) {
    for (size_t at = 0; at < sizeof ALGORITHMS / sizeof *ALGORITHMS; at += 1) {
        if (strcmp(ALGORITHMS[at].name, name) == 0) {
            return ALGORITHMS[at].number;
        }
    }
    (void)fprintf(stderr, "line %zu: no algorithm %s\n", line_number, name);
    exit(1);
}

/* Cut the next word off the line. */
static char *word(char **const rest) {
    char *const start = *rest;
    const size_t length = strcspn(start, " \r\n");
    CHECK(length != 0);
    *rest = start + length + (start[length] != '\0');
    start[length] = '\0';
    return start;
}

/* Decode a word where it is. */
static charon_part bytes(char *const text) {
    if (strcmp(text, "-") == 0) {
        return (charon_part){.data = NULL, .len = 0};
    }
    const size_t length = strlen(text) / 2;
    unsigned char *const data = (unsigned char *)text;
    for (size_t at = 0; at < length; at += 1) {
        const char digits[] = {text[2 * at], text[2 * at + 1], '\0'};
        data[at] = (unsigned char)strtoul(digits, NULL, 16);
    }
    return (charon_part){.data = data, .len = length};
}

static void check(const charon_engine *const engine, char *line) {
    const char *const name = word(&line);
    function *const start = start_of(name);
    charon_input input = {0};
    input.algorithm = algorithm_of(word(&line));
    input.key_format = (uint32_t)strtoul(word(&line), NULL, 10);
    input.number = strtoull(word(&line), NULL, 10);
    input.data = bytes(word(&line));
    input.key = bytes(word(&line));
    input.nonce = bytes(word(&line));
    input.associated = bytes(word(&line));
    input.info = bytes(word(&line));
    input.signature = bytes(word(&line));
    char *const result = word(&line);

    uint64_t operation = 0;
    const charon_error error = start(engine, &input, 7, &operation);
    if (error.kind != CHARON_ERROR_NONE) {
        CHECK(strcmp(result, "!") == 0);
        return;
    }
    charon_completion done = {0};
    CHECK(charon_wait(engine, CHARON_FOREVER, &done).kind == CHARON_ERROR_NONE);
    CHECK(done.operation == operation && done.tag == 7);
    if (strcmp(result, "!") == 0) {
        CHECK(done.outcome == CHARON_FAILED && done.data_len == 0);
    } else if (strcmp(result, "?") == 0) {
        CHECK(done.outcome == CHARON_COMPLETED && done.data_len != 0);
    } else if (strcmp(name, "checksum") == 0) {
        CHECK(done.outcome == CHARON_COMPLETED && done.value == strtoull(result, NULL, 16));
    } else {
        const charon_part expected = bytes(result);
        CHECK(done.outcome == CHARON_COMPLETED && done.data_len == expected.len);
        CHECK(expected.len == 0 || memcmp(done.data, expected.data, expected.len) == 0);
    }
    charon_completion_free(&done);
}

int main(void) {
    charon_engine *engine = NULL;
    CHECK(charon_engine_new(NULL, &engine).kind == CHARON_ERROR_NONE);
    static char line[16384];
    size_t checked = 0;
    while (fgets(line, (int)sizeof line, stdin) != NULL) {
        line_number += 1;
        if (line[0] != '#') {
            check(engine, line);
            checked += 1;
        }
    }
    CHECK(checked > 100);
    charon_engine_free(&engine);
    return 0;
}
