/* A program that knows only the header and the library. It prints nothing and returns 0 on
 * success. Its argument is a path it may create a file at. */
#include "charon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint64_t LIMIT = UINT64_C(20000000000);
static const uint64_t TAG = UINT64_C(0xfedcba9876543210);

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            (void)fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                  \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

static void ok_at(const charon_error error, const int line)
{
    if (error.kind != CHARON_ERROR_NONE) {
        (void)fprintf(stderr, "%s:%d: %s, system code %d\n", __FILE__, line,
                      charon_error_name(error.kind), error.os_code);
        exit(1);
    }
}

#define ok(call) ok_at((call), __LINE__)

static charon_completion take(const charon_engine *const engine, const uint64_t operation)
{
    charon_completion completion = {0};
    ok(charon_wait(engine, LIMIT, &completion));
    CHECK(completion.operation == operation && completion.tag == TAG);
    return completion;
}

static uint64_t twice(void *const context)
{
    uint64_t *const number = context;
    *number *= 2;
    return *number;
}

static void files(const charon_engine *const engine, const char *const path)
{
    static const uint8_t text[] = "carried across";
    const size_t len = sizeof text - 1;
    const uint32_t flags = CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_TRUNCATE;
    uint64_t file = 0;
    uint64_t operation = 0;
    ok(charon_file_open(engine, path, strlen(path), flags, &file));

    ok(charon_write(engine, file, 0, text, len, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == len && done.data == NULL);
    charon_completion_free(&done);

    ok(charon_read(engine, file, 8, 100, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == len - 8);
    CHECK(done.data_len == len - 8 && memcmp(done.data, text + 8, len - 8) == 0);
    charon_completion_free(&done);
    charon_completion_free(&done);
    CHECK(done.data == NULL && done.data_len == 0);

#ifdef _WIN32
    /* Windows keeps no position for the files of an engine. */
    const charon_error position =
        charon_read(engine, file, CHARON_CURRENT_POSITION, 4, TAG, &operation);
    CHECK(position.kind == CHARON_ERROR_INVALID_INPUT);
#else
    /* The file's own position moves past what was written and read. */
    ok(charon_write(engine, file, CHARON_CURRENT_POSITION, text, 3, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 3);
    charon_completion_free(&done);
    ok(charon_read(engine, file, CHARON_CURRENT_POSITION, 4, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.data_len == 4);
    CHECK(memcmp(done.data, text + 3, 4) == 0);
    charon_completion_free(&done);
#endif

    /* Nothing to move is no error. */
    ok(charon_write(engine, file, 0, NULL, 0, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 0);
    charon_completion_free(&done);
    ok(charon_read(engine, file, 0, 0, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.data_len == 0);
    charon_completion_free(&done);

    ok(charon_read(engine, file, 1000, 100, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.data_len == 0);
    charon_completion_free(&done);

    /* A closed file's number stays closed when its place is used again. */
    const uint64_t old = file;
    ok(charon_file_close(engine, file));
    CHECK(charon_file_close(engine, old).kind == CHARON_ERROR_BAD_DESCRIPTOR);
    ok(charon_file_open(engine, path, strlen(path), CHARON_OPEN_READ, &file));
    CHECK(file != old);
    CHECK(charon_read(engine, old, 0, 1, TAG, &operation).kind == CHARON_ERROR_BAD_DESCRIPTOR);

    /* Writing to a file open for reading fails in the system or before it. */
    const charon_error refused = charon_write(engine, file, 0, text, len, TAG, &operation);
    if (refused.kind == CHARON_ERROR_NONE) {
        done = take(engine, operation);
        CHECK(done.outcome == CHARON_FAILED && done.error.kind != CHARON_ERROR_NONE);
        CHECK(done.error.os_code != 0);
        charon_completion_free(&done);
    }
    ok(charon_file_close(engine, file));
    CHECK(remove(path) == 0);

    const charon_error missing = charon_file_open(engine, path, strlen(path), CHARON_OPEN_READ, &file);
    CHECK(missing.kind == CHARON_ERROR_NOT_FOUND && missing.os_code != 0);
}

static void refusals(const charon_engine *const engine)
{
    uint64_t number = 0;
    uint8_t supported = 2;
    ok(charon_engine_supports(engine, "Read", 4, &supported));
    CHECK(supported == 1);
    CHECK(charon_engine_supports(engine, "read", 4, &supported).kind == CHARON_ERROR_NOT_FOUND);
    CHECK(charon_engine_supports(NULL, "Read", 4, &supported).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_file_open(engine, "a", 1, 64, &number).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_file_open(engine, NULL, 1, CHARON_OPEN_READ, &number).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_read(engine, 77, 0, 1, TAG, &number).kind == CHARON_ERROR_BAD_DESCRIPTOR);
    CHECK(charon_read(engine, 77, 0, 1, TAG, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_offload(engine, NULL, NULL, TAG, &number).kind == CHARON_ERROR_INVALID_INPUT);
    uint64_t untouched = 1;
    CHECK(charon_offload(engine, twice, &untouched, TAG, &number).kind == CHARON_ERROR_UNSUPPORTED);
    CHECK(untouched == 1);
    CHECK(charon_cancel(engine, 12345).kind == CHARON_ERROR_NOT_FOUND);
    CHECK(charon_wait(engine, 0, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    charon_completion none = {0};
    CHECK(charon_wait(engine, 1000000, &none).kind == CHARON_ERROR_TIMED_OUT);
    CHECK(strcmp(charon_error_name(CHARON_ERROR_BUSY), "Busy") == 0);
    CHECK(strcmp(charon_error_name(4000000000U), "Unknown") == 0);

    charon_engine *other = NULL;
    charon_config config = {0};
    CHECK(charon_engine_new(&config, &other).kind == CHARON_ERROR_INVALID_INPUT);
    config.size = (uint32_t)sizeof config;
    config.flags = 1U << 31;
    CHECK(charon_engine_new(&config, &other).kind == CHARON_ERROR_UNSUPPORTED);
    CHECK(other == NULL);
    /* A record of a later version works while its new fields are 0. */
    struct {
        charon_config known;
        uint32_t later[2];
    } newer = {.known = {.size = (uint32_t)sizeof newer, .capacity = 1, .workers = 1}};
    newer.later[1] = 1;
    CHECK(charon_engine_new(&newer.known, &other).kind == CHARON_ERROR_UNSUPPORTED);
    newer.later[1] = 0;
    ok(charon_engine_new(&newer.known, &other));
    /* One operation fills this engine until its completion is taken. */
    uint64_t first = 0;
    ok(charon_sleep(other, 0, TAG, &first));
    CHECK(charon_sleep(other, 0, TAG, &number).kind == CHARON_ERROR_BUSY);
    charon_completion done = take(other, first);
    charon_completion_free(&done);
    ok(charon_sleep(other, UINT64_MAX / 2, TAG, &number));
    CHECK(charon_wait(other, 1000000, &done).kind == CHARON_ERROR_TIMED_OUT);
    charon_engine_free(&other); /* with work in flight */
    CHECK(other == NULL);
    charon_engine_free(&other);
    charon_engine_free(NULL);
}

int main(const int count, char *const *const arguments)
{
    CHECK(count == 2);
    CHECK(charon_abi_version() == CHARON_ABI_VERSION);
    charon_engine *engine = NULL;
    ok(charon_engine_new(NULL, &engine));
    files(engine, arguments[1]);
    refusals(engine);
    charon_engine_free(&engine);

    const charon_config config = {.size = (uint32_t)sizeof config,
                                  .flags = CHARON_CONFIG_OFFLOAD_MAY_BLOCK};
    ok(charon_engine_new(&config, &engine));

    uint64_t operation = 0;
    ok(charon_sleep(engine, UINT64_C(3600000000000), TAG, &operation));
    ok(charon_cancel(engine, operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_CANCELED && done.effect == CHARON_EFFECT_NONE);
    charon_completion_free(&done);
    CHECK(charon_cancel(engine, operation).kind == CHARON_ERROR_NOT_FOUND);

    uint64_t number = 21;
    ok(charon_offload(engine, twice, &number, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.value == 42 && number == 42);
    charon_completion_free(&done);

    /* After a shutdown the last completion still arrives, and then nothing more. */
    ok(charon_sleep(engine, UINT64_C(3600000000000), TAG, &operation));
    ok(charon_engine_shutdown(engine));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_CANCELED);
    charon_completion_free(&done);
    CHECK(charon_wait(engine, CHARON_FOREVER, &done).kind == CHARON_ERROR_CLOSED);
    CHECK(charon_sleep(engine, 0, TAG, &operation).kind != CHARON_ERROR_NONE);
    charon_engine_free(&engine);
    CHECK(engine == NULL);
    return 0;
}
