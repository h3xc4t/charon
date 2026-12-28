/* A program that knows only the header and the library. It prints nothing and
 * returns 0 on success. Its argument is a path it may create a file at. */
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

static void ok_at(const charon_error error, const int line) {
    if (error.kind != CHARON_ERROR_NONE) {
        (void)fprintf(
            stderr,
            "%s:%d: %s, system code %d\n",
            __FILE__,
            line,
            charon_error_name(error.kind),
            error.os_code);
        exit(1);
    }
}

#define ok(call) ok_at((call), __LINE__)

static charon_completion take(const charon_engine *const engine, const uint64_t operation) {
    charon_completion completion = {0};
    ok(charon_wait(engine, LIMIT, &completion));
    CHECK(completion.operation == operation && completion.tag == TAG);
    return completion;
}

static uint64_t twice(void *const context) {
    uint64_t *const number = context;
    *number *= 2;
    return *number;
}

static void files(const charon_engine *const engine, const char *const path) {
    static const uint8_t text[] = "carried across";
    const size_t len = sizeof text - 1;
    const uint32_t flags =
        CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_TRUNCATE;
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

    const charon_error missing =
        charon_file_open(engine, path, strlen(path), CHARON_OPEN_READ, &file);
    CHECK(missing.kind == CHARON_ERROR_NOT_FOUND && missing.os_code != 0);
}

/* Take the completion of an operation that must succeed, and return its number.
 */
static uint64_t finish(const charon_engine *const engine, const uint64_t operation) {
    charon_completion done = take(engine, operation);
    ok(done.error);
    CHECK(done.outcome == CHARON_COMPLETED);
    const uint64_t value = done.value;
    charon_completion_free(&done);
    return value;
}

/* What a system lacks is refused before or by the system, always with this
 * kind. `operation` is a pointer because C may evaluate it before the call that
 * gives `started`. */
static void optional(
    const charon_engine *const engine,
    const charon_error started,
    const uint64_t *const operation) {
    charon_error error = started;
    if (started.kind == CHARON_ERROR_NONE) {
        charon_completion done = take(engine, *operation);
        error = done.error;
        charon_completion_free(&done);
    }
    if (error.kind != CHARON_ERROR_UNSUPPORTED) {
        ok(error);
    }
}

static void paths(const charon_engine *const engine, const char *const base) {
    char directory[1024];
    char one[1100];
    char two[1100];
    CHECK(snprintf(directory, sizeof directory, "%s-d", base) < (int)sizeof directory);
    CHECK(snprintf(one, sizeof one, "%s/one", directory) < (int)sizeof one);
    CHECK(snprintf(two, sizeof two, "%s/two", directory) < (int)sizeof two);
    const size_t one_len = strlen(one);
    const size_t two_len = strlen(two);
    uint64_t operation = 0;
    ok(charon_create_directory(engine, 0, directory, strlen(directory), TAG, &operation));
    CHECK(finish(engine, operation) == 0);

    const uint32_t flags =
        CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_EXCLUSIVE;
    ok(charon_open(engine, 0, one, one_len, flags, TAG, &operation));
    const uint64_t file = finish(engine, operation);
    CHECK(file != 0);
    ok(charon_truncate(engine, file, 12, TAG, &operation));
    (void)finish(engine, operation);
    ok(charon_sync(engine, file, 1, TAG, &operation));
    (void)finish(engine, operation);
    optional(
        engine,
        charon_sync_range(engine, file, 0, 0, CHARON_SYNC_WRITE, TAG, &operation),
        &operation);
    optional(
        engine,
        charon_advise(engine, file, 0, 0, CHARON_ADVICE_RANDOM, TAG, &operation),
        &operation);
    optional(
        engine,
        charon_allocate(engine, file, 0, 4, CHARON_ALLOCATE_KEEP_SIZE, TAG, &operation),
        &operation);
    ok(charon_lock(engine, file, 0, 0, CHARON_LOCK_NO_WAIT, TAG, &operation));
    (void)finish(engine, operation);
    ok(charon_unlock(engine, file, 0, 0, TAG, &operation));
    (void)finish(engine, operation);
    static const uint8_t value[] = {1, 2, 3};
    optional(
        engine,
        charon_set_attribute(
            engine,
            file,
            "",
            0,
            "user.charon",
            11,
            value,
            sizeof value,
            CHARON_ATTRIBUTE_SET,
            TAG,
            &operation),
        &operation);
    const charon_error got =
        charon_get_attribute(engine, 0, one, one_len, "user.charon", 11, 16, TAG, &operation);
    if (got.kind == CHARON_ERROR_NONE) {
        charon_completion done = take(engine, operation);
        if (done.outcome == CHARON_COMPLETED) {
            CHECK(done.data_len == sizeof value && memcmp(done.data, value, sizeof value) == 0);
        }
        charon_completion_free(&done);
    }

    ok(charon_stat(engine, 0, one, one_len, CHARON_NO_FOLLOW, TAG, &operation));
    charon_completion done = take(engine, operation);
    charon_metadata metadata = {0};
    ok(charon_completion_metadata(&done, &metadata));
    CHECK((metadata.known & CHARON_METADATA_SIZE) != 0 && metadata.size == 12);
    CHECK((metadata.known & CHARON_METADATA_KIND) != 0 && metadata.kind == CHARON_KIND_FILE);
    CHECK(charon_completion_metadata(&done, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    charon_completion_free(&done);
    CHECK(charon_completion_metadata(&done, &metadata).kind == CHARON_ERROR_INVALID_INPUT);

    ok(charon_close(engine, file, TAG, &operation));
    (void)finish(engine, operation);
    CHECK(charon_close(engine, file, TAG, &operation).kind == CHARON_ERROR_BAD_DESCRIPTOR);

    ok(charon_link(engine, 0, one, one_len, 0, two, two_len, 0, TAG, &operation));
    (void)finish(engine, operation);
    ok(charon_remove_file(engine, 0, one, one_len, TAG, &operation));
    (void)finish(engine, operation);
    ok(charon_rename(engine, 0, two, two_len, 0, one, one_len, TAG, &operation));
    (void)finish(engine, operation);
#ifndef _WIN32
    /* Windows lets few users create links. */
    ok(charon_symlink(engine, "one", 3, 0, two, two_len, TAG, &operation));
    (void)finish(engine, operation);
    ok(charon_remove_file(engine, 0, two, two_len, TAG, &operation));
    (void)finish(engine, operation);
#endif
    ok(charon_remove_file(engine, 0, one, one_len, TAG, &operation));
    (void)finish(engine, operation);
    ok(charon_remove_directory(engine, 0, directory, strlen(directory), TAG, &operation));
    (void)finish(engine, operation);

    /* Nothing starts with a wrong argument. */
    CHECK(
        charon_open(engine, 0, one, one_len, 0, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_open(engine, 0, "a\0b", 3, CHARON_OPEN_READ, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_open(engine, 0, one, one_len, CHARON_OPEN_READ | CHARON_OPEN_CREATE, TAG, &operation)
            .kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_open(engine, 0, one, one_len, 1U << 31, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_stat(engine, 77, one, one_len, 0, TAG, &operation).kind ==
        CHARON_ERROR_BAD_DESCRIPTOR);
    CHECK(charon_allocate(engine, 77, 0, 0, 0, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_get_attribute(engine, 77, one, one_len, "user.charon", 11, 16, TAG, &operation)
            .kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_lock(engine, 77, 1, 0, 0, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
}

static void refusals(const charon_engine *const engine) {
    uint64_t number = 0;
    uint8_t supported = 2;
    ok(charon_engine_supports(engine, "Read", 4, &supported));
    CHECK(supported == 1);
    CHECK(charon_engine_supports(engine, "read", 4, &supported).kind == CHARON_ERROR_NOT_FOUND);
    CHECK(charon_engine_supports(NULL, "Read", 4, &supported).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_file_open(engine, "a", 1, 64, &number).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_file_open(engine, NULL, 1, CHARON_OPEN_READ, &number).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_read(engine, 77, 0, 1, TAG, &number).kind == CHARON_ERROR_BAD_DESCRIPTOR);
    CHECK(charon_read(engine, 77, 0, 1, TAG, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_offload(engine, CHARON_OFFLOAD_LOCAL, NULL, NULL, TAG, &number).kind ==
        CHARON_ERROR_INVALID_INPUT);
    uint64_t untouched = 1;
    CHECK(
        charon_offload(engine, CHARON_OFFLOAD_LOCAL, twice, &untouched, TAG, &number).kind ==
        CHARON_ERROR_UNSUPPORTED);
    charon_call refused = {.function = twice, .context = &untouched};
    CHECK(
        charon_scoped_offload(engine, CHARON_OFFLOAD_LOCAL, &refused, 1).kind ==
        CHARON_ERROR_UNSUPPORTED);
    CHECK(refused.error.kind == CHARON_ERROR_UNSUPPORTED && untouched == 1);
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
    config.quirks = 1U << 31;
    CHECK(charon_engine_new(&config, &other).kind == CHARON_ERROR_UNSUPPORTED);
    config.quirks = 0;
    config.backends = 1U << 31;
    CHECK(charon_engine_new(&config, &other).kind == CHARON_ERROR_UNSUPPORTED);
    config.ring_entries = 8;
    config.elastic_workers = 2;
    config.elastic_idle_ms = 1;
    config.release_grace_ms = 1;
    /* Without the workers nothing can open a file, except for io_uring. */
    config.backends = ~(uint32_t)(CHARON_BACKEND_BLOCKING_POOL | CHARON_BACKEND_LINUX_IO_URING) &
                      (CHARON_BACKEND_BLOCKING_POOL * 2U - 1U);
    ok(charon_engine_new(&config, &other));
    CHECK(
        charon_open(other, 0, "a", 1, CHARON_OPEN_READ, TAG, &number).kind ==
        CHARON_ERROR_UNSUPPORTED);
    charon_engine_free(&other);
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

static void vectored(const charon_engine *const engine, const char *const path) {
    const uint32_t flags =
        CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_TRUNCATE;
    uint64_t file = 0;
    uint64_t operation = 0;
    ok(charon_file_open(engine, path, strlen(path), flags, &file));

    const charon_part parts[] = {{(const uint8_t *)"one", 3}, {(const uint8_t *)"two", 3}};
    ok(charon_write_vectored(engine, file, 0, parts, 2, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 6);
    charon_completion_free(&done);

    const size_t lens[] = {4, 2, 9};
    ok(charon_read_vectored(engine, file, 0, lens, 3, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 6 && done.second == 3);
    size_t len = 0;
    const uint8_t *data = charon_completion_part(&done, 0, &len);
    CHECK(len == 4 && memcmp(data, "onet", 4) == 0);
    data = charon_completion_part(&done, 1, &len);
    CHECK(len == 2 && memcmp(data, "wo", 2) == 0);
    CHECK(charon_completion_part(&done, 2, &len) == NULL && len == 0);
    CHECK(charon_completion_part(&done, 3, &len) == NULL && len == 0);
    CHECK(charon_completion_part(NULL, 0, NULL) == NULL);
    charon_completion_free(&done);

    const size_t many[CHARON_MAX_PARTS + 1] = {1};
    CHECK(
        charon_read_vectored(engine, file, 0, many, CHARON_MAX_PARTS + 1, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_read_vectored(engine, file, 0, NULL, 1, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_write_vectored(engine, file, 0, NULL, 0, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);

    charon_alignment alignment = {1, 1, 1};
    ok(charon_direct_alignment(engine, file, &alignment));
    CHECK(alignment.offset == 0 && alignment.len == 0 && alignment.max_len == 0);
    CHECK(charon_direct_alignment(engine, file, NULL).kind == CHARON_ERROR_INVALID_INPUT);

    const charon_error copied = charon_copy_range(engine, file, 0, file, 10, 3, TAG, &operation);
    if (copied.kind != CHARON_ERROR_UNSUPPORTED) {
        ok(copied);
        done = take(engine, operation);
        CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 3);
        charon_completion_free(&done);
    }
    ok(charon_transfer(engine, file, 0, file, 10, 3, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 3);
    charon_completion_free(&done);
    /* A file needs an offset. */
    CHECK(
        charon_transfer(engine, file, CHARON_CURRENT_POSITION, file, 10, 3, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    ok(charon_file_close(engine, file));
}

static uint64_t opened(const charon_engine *const engine, const uint64_t operation) {
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.value != 0);
    const uint64_t file = done.value;
    charon_completion_free(&done);
    return file;
}

static uint64_t
value_at(const charon_engine *const engine, const uint64_t operation, const int line) {
    charon_completion done = take(engine, operation);
    ok_at(done.error, line);
    CHECK(done.outcome == CHARON_COMPLETED);
    const uint64_t result = done.value;
    charon_completion_free(&done);
    return result;
}

#define value(engine, operation) value_at((engine), (operation), __LINE__)

#if defined(__linux__)
#define SYSTEM ON_LINUX
#elif defined(__APPLE__)
#define SYSTEM ON_APPLE
#elif defined(__FreeBSD__)
#define SYSTEM ON_FREEBSD
#elif defined(_WIN32)
#define SYSTEM ON_WINDOWS
#else
#define SYSTEM 0
#endif

enum {
    ON_LINUX = 1,
    ON_APPLE = 2,
    ON_FREEBSD = 4,
    ON_WINDOWS = 8,
    MAY_FAIL = 16,
    DATAGRAMS = 7,
    ALL = 15
};

/* An option runs where it exists, is refused elsewhere, and has its value checked everywhere. */
static void options_of_systems(const charon_engine *const engine, const uint64_t stream) {
    static const struct {
        uint32_t option;
        uint32_t systems;
        uint64_t good;
        uint64_t bad;
    } options[] = {
        {CHARON_OPTION_NOT_SENT_LOW, ON_LINUX | ON_APPLE, 4096, UINT64_MAX},
        {CHARON_OPTION_RECEIVE_LOW, ON_LINUX | ON_APPLE | ON_FREEBSD, 2, 0},
        {CHARON_OPTION_MAX_SEGMENT, ON_LINUX | ON_APPLE | ON_FREEBSD, 1000, 0},
        {CHARON_OPTION_ACK_FREQUENCY, ON_WINDOWS, 1, 0},
        {CHARON_OPTION_KEEP_ALIVE_TIMES, ON_WINDOWS, UINT64_C(60000) << 32 | 1000, 0},
        {CHARON_OPTION_BUSY_POLL, ON_LINUX | MAY_FAIL, 50000, 0},
        {CHARON_OPTION_PREFER_BUSY_POLL, ON_LINUX | MAY_FAIL, 1, 2},
        {CHARON_OPTION_BUSY_POLL_BUDGET, ON_LINUX | MAY_FAIL, 8, UINT64_MAX},
        {CHARON_OPTION_MAX_PACING_RATE, ON_LINUX, 1000000, UINT64_MAX},
        {CHARON_OPTION_MARK, ON_LINUX | MAY_FAIL, 9, UINT64_MAX},
        {CHARON_OPTION_PRIORITY, ON_LINUX, 5, UINT64_MAX},
        {CHARON_OPTION_QUICK_ACK, ON_LINUX, 1, 2},
        {CHARON_OPTION_USER_TIMEOUT, ON_LINUX, UINT64_C(5000000000), 0},
        {CHARON_OPTION_THIN_LINEAR_TIMEOUTS, ON_LINUX, 1, 2},
        {CHARON_OPTION_CORK, ON_LINUX, 0, 2},
        {CHARON_OPTION_NO_PUSH, ON_APPLE, 0, 2},
        {CHARON_OPTION_CONNECT_TIMEOUT, ON_APPLE, UINT64_C(5000000000), UINT64_MAX},
        {CHARON_OPTION_SERVICE_TYPE, ON_APPLE, CHARON_SERVICE_RESPONSIVE_DATA, 9},
        {CHARON_OPTION_USER_COOKIE, ON_FREEBSD, 7, UINT64_MAX},
        /* The stream is not a VM socket. */
        {CHARON_OPTION_VSOCK_BUFFER, ON_LINUX | MAY_FAIL, 65536, 0},
        {CHARON_OPTION_VSOCK_BUFFER_MIN, ON_LINUX | MAY_FAIL, 65536, 0},
        {CHARON_OPTION_VSOCK_BUFFER_MAX, ON_LINUX | MAY_FAIL, 65536, 0},
        {CHARON_OPTION_VSOCK_CONNECT_TIMEOUT, ON_LINUX | MAY_FAIL, 1000000, 0}};
    uint64_t operation = 0;
    for (size_t index = 0; index < sizeof options / sizeof options[0]; index++) {
        const uint32_t option = options[index].option;
        /* 0 stands for an option that takes every value. */
        const int checked = options[index].bad != 0 || option == CHARON_OPTION_RECEIVE_LOW ||
                            option == CHARON_OPTION_MAX_SEGMENT ||
                            option == CHARON_OPTION_ACK_FREQUENCY;
        if (checked != 0) {
            CHECK(
                charon_set_option(engine, stream, option, options[index].bad, TAG, &operation)
                    .kind == CHARON_ERROR_INVALID_INPUT);
        }
        const charon_error started =
            charon_set_option(engine, stream, option, options[index].good, TAG, &operation);
        if ((options[index].systems & SYSTEM) == 0) {
            CHECK(started.kind == CHARON_ERROR_UNSUPPORTED);
        } else if ((options[index].systems & MAY_FAIL) == 0) {
            ok(started);
            (void)value(engine, operation);
        } else if (started.kind == 0) {
            charon_completion done;
            ok(charon_wait(engine, LIMIT, &done));
            CHECK(done.tag == TAG);
            charon_completion_free(&done);
        } else {
            CHECK(started.kind == CHARON_ERROR_INVALID_INPUT);
        }
    }
    static const struct {
        uint32_t option;
        uint32_t systems;
        const char *name;
    } names[] = {
        {CHARON_NAME_CONGESTION, ON_LINUX | ON_FREEBSD, "cubic"},
        {CHARON_NAME_TCP_STACK, ON_FREEBSD, "freebsd"}};
    for (size_t index = 0; index < sizeof names / sizeof names[0]; index++) {
        const uint8_t *const name = (const uint8_t *)names[index].name;
        const charon_error started = charon_set_option_name(
            engine, stream, names[index].option, name, strlen(names[index].name), TAG, &operation);
        if ((names[index].systems & SYSTEM) != 0) {
            ok(started);
            (void)value(engine, operation);
        } else {
            CHECK(started.kind == CHARON_ERROR_UNSUPPORTED);
        }
    }
    const uint8_t name[] = {'r', 'e', 'n', 'o'};
    CHECK(
        charon_set_option_name(engine, stream, CHARON_NAME_CONGESTION, name, 0, TAG, &operation)
            .kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_set_option_name(engine, stream, 3, name, sizeof name, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
}

static void sockets(const charon_engine *const engine) {
    uint64_t operation = 0;
    charon_address address = {.family = CHARON_ADDRESS_IPV4, .bytes = {127, 0, 0, 1}};
    ok(charon_socket(
        engine,
        CHARON_ADDRESS_IPV4,
        CHARON_SOCKET_STREAM,
        CHARON_SOCKET_REUSE_ADDRESS,
        TAG,
        &operation));
    const uint64_t listener = opened(engine, operation);
    ok(charon_bind(engine, listener, &address, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_listen(engine, listener, 8, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_socket_address(engine, listener, 0, &address));
    CHECK(address.family == CHARON_ADDRESS_IPV4 && address.port != 0 && address.bytes[0] == 127);

    ok(charon_socket(
        engine,
        CHARON_ADDRESS_IPV4,
        CHARON_SOCKET_STREAM,
        CHARON_SOCKET_NO_DELAY,
        TAG,
        &operation));
    const uint64_t client = opened(engine, operation);
    ok(charon_connect(engine, client, &address, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_accept(engine, listener, TAG, &operation));
    const uint64_t server = opened(engine, operation);
    charon_address peer;
    charon_address own;
    ok(charon_socket_address(engine, server, 1, &peer));
    ok(charon_socket_address(engine, client, 0, &own));
    CHECK(peer.port == own.port && peer.port != 0);

    const charon_error sent =
        charon_send(engine, client, (const uint8_t *)"hello", 5, TAG, &operation);
    if (sent.kind == CHARON_ERROR_UNSUPPORTED) {
        ok(charon_write(
            engine, client, CHARON_CURRENT_POSITION, (const uint8_t *)"hello", 5, TAG, &operation));
    } else {
        ok(sent);
    }
    (void)value(engine, operation);
    const charon_error polled = charon_poll(engine, server, CHARON_READY_READ, TAG, &operation);
    if (polled.kind != CHARON_ERROR_UNSUPPORTED) {
        ok(polled);
        CHECK((value(engine, operation) & CHARON_READY_READ) != 0);
    }
    ok(charon_receive(engine, server, 100, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(
        done.outcome == CHARON_COMPLETED && done.data_len == 5 &&
        memcmp(done.data, "hello", 5) == 0);
    charon_completion_free(&done);
    /* Some want a connected socket. */
    options_of_systems(engine, server);
    ok(charon_shutdown(engine, client, CHARON_SHUTDOWN_SEND, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_receive(engine, server, 100, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.data_len == 0);
    charon_completion_free(&done);

    /* A canceled accept gives its place back. */
    ok(charon_accept(engine, listener, TAG, &operation));
    ok(charon_cancel(engine, operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_CANCELED && done.value == 0);
    charon_completion_free(&done);

    const uint32_t invalid = CHARON_ERROR_INVALID_INPUT;
    CHECK(charon_socket(engine, 99, CHARON_SOCKET_STREAM, 0, TAG, &operation).kind == invalid);
    CHECK(charon_socket(engine, CHARON_ADDRESS_IPV4, 0, 0, TAG, &operation).kind == invalid);
    CHECK(
        charon_socket(engine, CHARON_ADDRESS_IPV4, CHARON_SOCKET_STREAM, 1U << 7, TAG, &operation)
            .kind == invalid);
    CHECK(charon_connect(engine, client, NULL, TAG, &operation).kind == invalid);
    address.port = 65536;
    CHECK(charon_bind(engine, client, &address, TAG, &operation).kind == invalid);
    address = (charon_address){.family = CHARON_ADDRESS_UNIX, .len = 109};
    CHECK(charon_bind(engine, client, &address, TAG, &operation).kind == invalid);
    address.family = CHARON_ADDRESS_UNNAMED;
    CHECK(charon_bind(engine, client, &address, TAG, &operation).kind == invalid);
    CHECK(charon_shutdown(engine, client, 0, TAG, &operation).kind == invalid);
    CHECK(charon_poll(engine, client, CHARON_READY_ERROR, TAG, &operation).kind == invalid);
    CHECK(charon_socket_address(engine, 77, 0, &address).kind == CHARON_ERROR_BAD_DESCRIPTOR);

    ok(charon_file_close(engine, client));
    ok(charon_file_close(engine, server));
    ok(charon_file_close(engine, listener));
}

static void streams(void) {
    const charon_config config = {
        .size = (uint32_t)sizeof config, .stream_buffers = 4, .stream_buffer_size = 1024};
    charon_engine *engine = NULL;
    ok(charon_engine_new(&config, &engine));
    uint64_t operation = 0;
    charon_address address = {.family = CHARON_ADDRESS_IPV4, .bytes = {127, 0, 0, 1}};
    ok(charon_socket(engine, CHARON_ADDRESS_IPV4, CHARON_SOCKET_STREAM, 0, TAG, &operation));
    const uint64_t listener = opened(engine, operation);
    ok(charon_bind(engine, listener, &address, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_listen(engine, listener, 8, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_socket_address(engine, listener, 0, &address));

    uint64_t accepting = 0;
    ok(charon_accept_stream(engine, listener, 1, TAG, &accepting));
    uint64_t servers[2];
    for (size_t index = 0; index < 2; index++) {
        /* On an engine of its own, so that each engine has one kind of completion to take. */
        charon_engine *other = NULL;
        ok(charon_engine_new(NULL, &other));
        ok(charon_socket(other, CHARON_ADDRESS_IPV4, CHARON_SOCKET_STREAM, 0, TAG, &operation));
        const uint64_t client = opened(other, operation);
        ok(charon_connect(other, client, &address, TAG, &operation));
        (void)value(other, operation);
        charon_completion taken = take(engine, accepting);
        CHECK(taken.outcome == CHARON_COMPLETED && taken.more != 0 && taken.value != 0);
        servers[index] = taken.value;
        charon_completion_free(&taken);
        ok(charon_stream_credit(engine, accepting, 1));
        ok(charon_write(
            other, client, CHARON_CURRENT_POSITION, (const uint8_t *)"hello", 5, TAG, &operation));
        (void)value(other, operation);
        charon_engine_free(&other);
    }
    ok(charon_cancel(engine, accepting));
    charon_completion done = take(engine, accepting);
    CHECK(done.outcome == CHARON_CANCELED && done.more == 0 && done.value == 0);
    charon_completion_free(&done);
    CHECK(charon_stream_credit(engine, accepting, 1).kind == CHARON_ERROR_NOT_FOUND);

    for (size_t index = 0; index < 2; index++) {
        ok(charon_receive_stream(engine, servers[index], 8, TAG, &operation));
        size_t received = 0;
        done = take(engine, operation);
        while (done.more != 0) {
            CHECK(
                done.data_len <= 5 - received &&
                memcmp(done.data, &"hello"[received], done.data_len) == 0);
            received += done.data_len;
            charon_completion_free(&done);
            done = take(engine, operation);
        }
        CHECK(done.outcome == CHARON_COMPLETED && done.data_len == 0 && received == 5);
        charon_completion_free(&done);
        ok(charon_file_close(engine, servers[index]));
    }
    CHECK(
        charon_accept_stream(engine, listener, 0, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_read_stream(engine, servers[0], 1, TAG, &operation).kind ==
        CHARON_ERROR_BAD_DESCRIPTOR);
    ok(charon_file_close(engine, listener));
    charon_engine_free(&engine);
}

/* Files that travel over a Unix-domain socket. Windows refuses to pass them. */
static void passing(const char *const path) {
#ifndef _WIN32
    static const char name[] = "c.socket";
#endif
    const charon_config config = {
        .size = (uint32_t)sizeof config,
        .quirks =
            CHARON_QUIRK_RECV_HANDLES_LATE_CLOEXEC | CHARON_QUIRK_UNIX_PATH_CONNECT_MAY_BLOCK};
    charon_engine *engine = NULL;
    ok(charon_engine_new(&config, &engine));
    uint64_t operation = 0;
    uint64_t file = 0;
    ok(charon_file_open(
        engine,
        path,
        strlen(path),
        CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_TRUNCATE,
        &file));
    const uint64_t files[2] = {file, file};
    CHECK(
        charon_send_files(engine, file, 1, files, 0, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
#ifdef _WIN32
    CHECK(
        charon_send_files(engine, file, 1, files, 1, TAG, &operation).kind ==
        CHARON_ERROR_UNSUPPORTED);
    CHECK(charon_receive_files(engine, file, 1, TAG, &operation).kind == CHARON_ERROR_UNSUPPORTED);
#else
    charon_address address = {.family = CHARON_ADDRESS_UNIX, .len = sizeof name - 1};
    memcpy(address.bytes, name, sizeof name - 1);
    (void)remove(name); /* An aborted run leaves it. */
    uint64_t ends[3];
    for (size_t index = 0; index < 2; index++) {
        ok(charon_socket(engine, CHARON_ADDRESS_UNIX, CHARON_SOCKET_STREAM, 0, TAG, &operation));
        ends[index] = opened(engine, operation);
    }
    ok(charon_bind(engine, ends[0], &address, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_listen(engine, ends[0], 1, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_connect(engine, ends[1], &address, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_accept(engine, ends[0], TAG, &operation));
    ends[2] = opened(engine, operation);
    CHECK(remove(name) == 0);

    ok(charon_send_files(engine, ends[1], 200, files, 2, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_receive_files(engine, ends[2], 16, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 1);
    CHECK(done.carries == CHARON_CARRIES_FILES && done.value == 200 && done.second == 2);
    for (size_t index = 0; index < 2; index++) {
        uint64_t received = 0;
        ok(charon_completion_file(&done, index, &received));
        CHECK(received != 0 && received != file);
        ok(charon_file_close(engine, received));
    }
    CHECK(charon_completion_file(&done, 2, &file).kind == CHARON_ERROR_NOT_FOUND);
    charon_completion_free(&done);

    ok(charon_file_close(engine, ends[1]));
    ok(charon_receive_files(engine, ends[2], 1, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 0 && done.second == 0);
    charon_completion_free(&done);
#endif
    charon_engine_free(&engine);
}

static void datagrams(const charon_engine *const engine) {
    uint64_t operation = 0;
    charon_completion done;
    charon_address address = {.family = CHARON_ADDRESS_IPV4, .bytes = {127, 0, 0, 1}};
    uint64_t ends[2];
    for (size_t index = 0; index < 2; index++) {
        const charon_error made =
            charon_socket(engine, CHARON_ADDRESS_IPV4, CHARON_SOCKET_DATAGRAM, 0, TAG, &operation);
        if (made.kind == CHARON_ERROR_UNSUPPORTED) {
            return; /* Windows */
        }
        ok(made);
        ends[index] = opened(engine, operation);
        address.port = 0;
        ok(charon_bind(engine, ends[index], &address, TAG, &operation));
        (void)value(engine, operation);
    }
    ok(charon_socket_address(engine, ends[0], 0, &address));
    charon_address own;
    ok(charon_socket_address(engine, ends[1], 0, &own));
    /* A whole datagram, one that is cut short, and an empty one. */
    const size_t sizes[] = {5, 5, 0};
    const size_t room[] = {100, 2, 100};
    for (size_t index = 0; index < 3; index++) {
        ok(charon_send_to(
            engine, ends[1], (const uint8_t *)"hello", sizes[index], &address, TAG, &operation));
        (void)value(engine, operation);
        ok(charon_receive_from(engine, ends[0], room[index], TAG, &operation));
        done = take(engine, operation);
        const size_t got = sizes[index] < room[index] ? sizes[index] : room[index];
        CHECK(done.outcome == CHARON_COMPLETED && done.data_len == got);
        CHECK(done.value == (sizes[index] > room[index] ? 1 : 0));
        charon_address sender;
        ok(charon_completion_address(&done, 0, &sender));
        CHECK(sender.port == own.port && sender.family == CHARON_ADDRESS_IPV4);
        charon_completion_free(&done);
    }

    /* The engine has CHARON_QUIRK_COPY_ZERO_COPY_SEND, but not every system sends like that. */
    for (size_t index = 0; index < 2; index++) {
        const uint8_t *const data = (const uint8_t *)"hello";
        charon_error sent;
        if (index == 0) {
            sent = charon_send_to_zero_copy(engine, ends[1], data, 5, &address, TAG, &operation);
        } else {
            ok(charon_connect(engine, ends[1], &address, TAG, &operation));
            (void)value(engine, operation);
            sent = charon_send_zero_copy(engine, ends[1], data, 5, TAG, &operation);
        }
        if (sent.kind == CHARON_ERROR_UNSUPPORTED) {
            continue;
        }
        ok(sent);
        (void)value(engine, operation);
        ok(charon_receive_from(engine, ends[0], 100, TAG, &operation));
        done = take(engine, operation);
        CHECK(done.data_len == 5 && memcmp(done.data, data, 5) == 0);
        charon_completion_free(&done);
    }
    ok(charon_file_close(engine, ends[0]));
    ok(charon_file_close(engine, ends[1]));
}

/* What a datagram brings with it, and how one can be sent. */
static void details(const charon_engine *const engine) {
    const charon_socket_option reports[] = {
        {CHARON_OPTION_REPORT_HOP_LIMIT, 1, NULL, 0},
        {CHARON_OPTION_REPORT_TRAFFIC_CLASS, 1, NULL, 0},
        {CHARON_OPTION_REPORT_TIMESTAMP, 1, NULL, 0},
        {CHARON_OPTION_REPORT_DESTINATION, 1, NULL, 0},
        {CHARON_OPTION_COALESCE, 1, NULL, 0}};
    const charon_socket_option times[] = {
        {CHARON_OPTION_TTL, 9, NULL, 0},
        {CHARON_OPTION_TRANSMIT_REPORTS, 1, NULL, 0},
        {CHARON_OPTION_TRANSMIT_CLOCK, CHARON_CLOCK_MONOTONIC | CHARON_CLOCK_DEADLINE, NULL, 0}};
    const uint32_t ipv4 = CHARON_ADDRESS_IPV4;
    const uint32_t kind = CHARON_SOCKET_DATAGRAM;
    const int on_linux = SYSTEM == ON_LINUX;
    charon_address address = {.family = ipv4, .bytes = {127, 0, 0, 1}};
    uint64_t operation = 0;
    const charon_error made = charon_socket_with_options(
        engine, ipv4, kind, 0, reports, on_linux ? 5 : 4, TAG, &operation);
    if (made.kind == CHARON_ERROR_UNSUPPORTED) {
        return; /* Windows */
    }
    ok(made);
    const uint64_t receiver = opened(engine, operation);
    ok(charon_bind(engine, receiver, &address, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_socket_address(engine, receiver, 0, &address));
    ok(charon_socket_with_options(engine, ipv4, kind, 0, times, on_linux ? 3 : 1, TAG, &operation));
    const uint64_t sender = opened(engine, operation);
    /* FreeBSD takes a source only with a port of the unspecified address. */
    const charon_address anywhere = {.family = ipv4};
    ok(charon_bind(engine, sender, &anywhere, TAG, &operation));
    (void)value(engine, operation);

    /* From an address, and on Linux as datagrams of 4 bytes at a time that has passed. */
    const uint8_t *const data = (const uint8_t *)"0123456789";
    charon_send_details how = {.source = {.family = ipv4, .bytes = {127, 0, 0, 1}}};
    if (on_linux) {
        how.segment_size = 4;
        how.transmit_time = 1;
    }
    ok(charon_send_message(engine, sender, data, 10, &address, &how, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_receive_from(engine, receiver, 100, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.carries == CHARON_CARRIES_DATAGRAM);
    CHECK(done.data_len == 10);
    charon_datagram found;
    ok(charon_completion_datagram(&done, &found));
    CHECK(
        found.known == (CHARON_DATAGRAM_TIMESTAMP | CHARON_DATAGRAM_HOP_LIMIT |
                        CHARON_DATAGRAM_TRAFFIC_CLASS | CHARON_DATAGRAM_DESTINATION));
    CHECK(found.hop_limit == 9 && found.traffic_class == 0);
    CHECK(found.timestamp > UINT64_C(1700000000) * 1000000000);
    CHECK(found.segment_size == how.segment_size);
    CHECK(found.destination.family == ipv4 && found.destination.port == 0);
    CHECK(memcmp(found.destination.bytes, address.bytes, 4) == 0);
    CHECK(
        charon_completion_datagram(&done, NULL).kind == CHARON_ERROR_INVALID_INPUT &&
        charon_completion_datagram(NULL, &found).kind == CHARON_ERROR_INVALID_INPUT);
    charon_completion_free(&done);

    const charon_error report = charon_receive_transmit_report(engine, sender, TAG, &operation);
    if (on_linux) {
        ok(report);
        done = take(engine, operation);
        ok(charon_completion_datagram(&done, &found));
        CHECK((found.known & CHARON_DATAGRAM_TRANSMIT) != 0 && found.transmit_id == 0);
        CHECK((found.known & CHARON_DATAGRAM_TIMESTAMP) != 0);
        CHECK(
            found.transmit_stage == CHARON_TRANSMIT_SCHEDULED ||
            found.transmit_stage == CHARON_TRANSMIT_SENT);
    } else {
        CHECK(report.kind == CHARON_ERROR_UNSUPPORTED);
        ok(charon_sleep(engine, 1, TAG, &operation));
        done = take(engine, operation);
        CHECK(charon_completion_datagram(&done, &found).kind == CHARON_ERROR_NOT_FOUND);
    }
    charon_completion_free(&done);

    /* Zero copy may be missing, and wrong details are refused. */
    how = (charon_send_details){.flags = CHARON_SEND_ZERO_COPY};
    const charon_error zero =
        charon_send_message(engine, sender, data, 10, &address, &how, TAG, &operation);
    if (zero.kind == CHARON_ERROR_NONE) {
        done = take(engine, operation);
        CHECK(done.outcome == CHARON_COMPLETED || done.error.kind == CHARON_ERROR_UNSUPPORTED);
        charon_completion_free(&done);
    } else {
        CHECK(zero.kind == CHARON_ERROR_UNSUPPORTED);
    }
    const charon_send_details wrong[] = {
        {.flags = 2},
        {.segment_size = 65536},
        {.source = {.family = ipv4, .port = 1}},
        {.source = {.family = 77}}};
    for (size_t index = 0; index < sizeof wrong / sizeof wrong[0]; index++) {
        const charon_error refused =
            charon_send_message(engine, sender, data, 10, &address, &wrong[index], TAG, &operation);
        CHECK(refused.kind == CHARON_ERROR_INVALID_INPUT);
    }
    how = (charon_send_details){.network_interface = 1};
    CHECK(
        charon_send_message(engine, sender, data, 10, NULL, &how, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_send_message(engine, sender, data, 10, &address, NULL, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    const charon_socket_option no_clocks[] = {
        {CHARON_OPTION_TRANSMIT_CLOCK, 0, NULL, 0},
        {CHARON_OPTION_TRANSMIT_CLOCK, 5, NULL, 0},
        {CHARON_OPTION_TRANSMIT_CLOCK, 65, NULL, 0}};
    for (size_t index = 0; index < 3; index++) {
        CHECK(
            charon_socket_with_options(engine, ipv4, kind, 0, &no_clocks[index], 1, TAG, &operation)
                .kind == CHARON_ERROR_INVALID_INPUT);
    }
    ok(charon_file_close(engine, receiver));
    ok(charon_file_close(engine, sender));
}

/* The options of a socket from its start. */
static void setups(const charon_engine *const engine) {
    enum { SECOND = 1000000000 };
    static const uint8_t group[] = {239, 1, 2, 3};
    static const uint8_t no_group[] = {10, 1, 2, 3};
    static const struct {
        charon_socket_option option;
        uint32_t kind;
        uint32_t systems;
    } options[] = {
        {{CHARON_OPTION_NO_DELAY, 1, NULL, 0}, CHARON_SOCKET_STREAM, ALL},
        {{CHARON_OPTION_LINGER, 0, NULL, 0}, CHARON_SOCKET_STREAM, ALL},
        /* Apple systems want a connected socket, and FreeBSD first takes no more than 536. */
        {{CHARON_OPTION_MAX_SEGMENT, 1000, NULL, 0},
         CHARON_SOCKET_STREAM,
         ON_LINUX | ON_APPLE | ON_FREEBSD | MAY_FAIL},
        {{CHARON_OPTION_CORK, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_LINUX},
        {{CHARON_OPTION_NO_PUSH, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_APPLE},
        {{CHARON_OPTION_USER_COOKIE, 7, NULL, 0}, CHARON_SOCKET_STREAM, ON_FREEBSD},
        {{CHARON_OPTION_KEEP_ALIVE_IDLE, UINT64_C(60) * SECOND, NULL, 0},
         CHARON_SOCKET_STREAM,
         ALL},
        {{CHARON_OPTION_KEEP_ALIVE_INTERVAL, UINT64_C(5) * SECOND, NULL, 0},
         CHARON_SOCKET_STREAM,
         ALL},
        {{CHARON_OPTION_KEEP_ALIVE_COUNT, 4, NULL, 0}, CHARON_SOCKET_STREAM, ALL},
        {{CHARON_OPTION_FAST_OPEN, 1, NULL, 0}, CHARON_SOCKET_STREAM, ALL | MAY_FAIL},
        {{CHARON_OPTION_SEGMENT_SIZE, 1000, NULL, 0}, CHARON_SOCKET_DATAGRAM, ON_LINUX},
        {{CHARON_OPTION_MULTICAST_LOOP, 0, NULL, 0}, CHARON_SOCKET_DATAGRAM, DATAGRAMS},
        {{CHARON_OPTION_MULTICAST_TTL, 3, NULL, 0}, CHARON_SOCKET_DATAGRAM, DATAGRAMS},
        {{CHARON_OPTION_MULTICAST_INTERFACE, 0x7f000001, NULL, 0},
         CHARON_SOCKET_DATAGRAM,
         DATAGRAMS},
        /* A machine without a route for multicast refuses it. */
        {{CHARON_NAME_MULTICAST_GROUP, 0x7f000001, group, 4},
         CHARON_SOCKET_DATAGRAM,
         DATAGRAMS | MAY_FAIL},
        {{CHARON_OPTION_DEFER_ACCEPT, SECOND, NULL, 0},
         CHARON_SOCKET_STREAM,
         ON_LINUX | ON_FREEBSD | MAY_FAIL},
        {{CHARON_OPTION_FREE_BIND, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_LINUX | MAY_FAIL},
        {{CHARON_OPTION_TRANSPARENT, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_LINUX | MAY_FAIL},
        {{CHARON_OPTION_TCP_TIMESTAMPS, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_WINDOWS},
        {{CHARON_OPTION_PROCESSOR, 0, NULL, 0}, CHARON_SOCKET_STREAM, ON_WINDOWS | MAY_FAIL},
        {{CHARON_OPTION_FAIL_ON_ICMP_ERROR, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_WINDOWS},
        {{CHARON_OPTION_RANDOM_PORT, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_WINDOWS | ON_APPLE},
        {{CHARON_OPTION_REUSE_UNICAST_PORT, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_WINDOWS},
        {{CHARON_OPTION_PORT_SCALABILITY, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_WINDOWS},
        {{CHARON_OPTION_INCOMING_CPU, 0, NULL, 0}, CHARON_SOCKET_STREAM, ON_LINUX},
        {{CHARON_OPTION_ROUTING_TABLE, 0, NULL, 0}, CHARON_SOCKET_STREAM, ON_FREEBSD},
        {{CHARON_OPTION_BOUND_INTERFACE, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_APPLE},
        {{CHARON_OPTION_SHARE_WITH_USER, 1, NULL, 0}, CHARON_SOCKET_STREAM, ON_APPLE},
        {{CHARON_NAME_DEVICE, 0, (const uint8_t *)"lo", 2},
         CHARON_SOCKET_STREAM,
         ON_LINUX | MAY_FAIL},
        {{CHARON_NAME_CONGESTION, 0, (const uint8_t *)"cubic", 5},
         CHARON_SOCKET_STREAM,
         ON_LINUX | ON_FREEBSD}};
    const uint32_t ipv4 = CHARON_ADDRESS_IPV4;
    uint64_t operation = 0;
    for (size_t index = 0; index < sizeof options / sizeof options[0]; index++) {
        const uint32_t systems = options[index].systems;
        const charon_error started = charon_socket_with_options(
            engine, ipv4, options[index].kind, 0, &options[index].option, 1, TAG, &operation);
        charon_error failed = started;
        if (started.kind == CHARON_ERROR_NONE) {
            charon_completion done = take(engine, operation);
            failed = done.error;
            CHECK((done.outcome == CHARON_COMPLETED) == (done.value != 0));
            if (done.value != 0) {
                ok(charon_file_close(engine, done.value));
            }
            charon_completion_free(&done);
        }
        const uint32_t expected =
            (systems & SYSTEM) != 0 ? CHARON_ERROR_NONE : CHARON_ERROR_UNSUPPORTED;
        if (failed.kind != expected && (systems & MAY_FAIL) == 0) {
            (void)fprintf(
                stderr,
                "%s: option %u: %s, system code %d\n",
                __FILE__,
                options[index].option.option,
                charon_error_name(failed.kind),
                failed.os_code);
            exit(1);
        }
    }

    /* Several at once, which reach the socket. */
    const charon_socket_option several[] = {
        {CHARON_OPTION_MULTICAST_LOOP_IPV6, 0, NULL, 0},
        {CHARON_OPTION_MULTICAST_HOPS, 2, NULL, 0},
        {CHARON_OPTION_RECEIVE_BUFFER, 65536, NULL, 0}};
    const charon_error made = charon_socket_with_options(
        engine, CHARON_ADDRESS_IPV6, CHARON_SOCKET_DATAGRAM, 0, several, 3, TAG, &operation);
    if (SYSTEM == ON_WINDOWS) {
        CHECK(made.kind == CHARON_ERROR_UNSUPPORTED);
    } else {
        ok(made);
        ok(charon_file_close(engine, opened(engine, operation)));
    }
    ok(charon_socket_with_options(engine, ipv4, CHARON_SOCKET_STREAM, 0, NULL, 0, TAG, &operation));
    ok(charon_file_close(engine, opened(engine, operation)));

    const charon_socket_option wrong[][2] = {
        {{CHARON_OPTION_NO_DELAY, 1, NULL, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{0, 0, NULL, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{64, 0, NULL, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{UINT32_MAX, 0, NULL, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{CHARON_OPTION_MULTICAST_TTL, 256, NULL, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{CHARON_OPTION_KEEP_ALIVE_COUNT, 0, NULL, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{CHARON_OPTION_PROCESSOR, 256, NULL, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{CHARON_NAME_DEVICE, 0, group, 0}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{CHARON_NAME_MULTICAST_GROUP, 0, no_group, 4}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}},
        {{CHARON_NAME_MULTICAST_GROUP, 0, group, 3}, {CHARON_OPTION_NO_DELAY, 1, NULL, 0}}};
    for (size_t index = 0; index < sizeof wrong / sizeof wrong[0]; index++) {
        const charon_error refused = charon_socket_with_options(
            engine, ipv4, CHARON_SOCKET_STREAM, 0, wrong[index], 2, TAG, &operation);
        CHECK(refused.kind == CHARON_ERROR_INVALID_INPUT);
    }
    CHECK(
        charon_socket_with_options(engine, ipv4, CHARON_SOCKET_STREAM, 0, NULL, 1, TAG, &operation)
            .kind == CHARON_ERROR_INVALID_INPUT);
}

static void names_and_options(const charon_engine *const engine) {
    uint64_t operation = 0;
    const uint32_t invalid = CHARON_ERROR_INVALID_INPUT;
    ok(charon_resolve(engine, (const uint8_t *)"127.0.0.1", 9, 0, 0, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.second >= 1);
    charon_address address;
    ok(charon_completion_address(&done, 0, &address));
    CHECK(address.family == CHARON_ADDRESS_IPV4 && address.bytes[0] == 127);
    CHECK(charon_completion_address(&done, 16, &address).kind == CHARON_ERROR_NOT_FOUND);
    charon_completion_free(&done);
    CHECK(charon_resolve(engine, NULL, 0, 65536, 0, TAG, &operation).kind == invalid);

    ok(charon_socket(engine, CHARON_ADDRESS_IPV4, CHARON_SOCKET_STREAM, 0, TAG, &operation));
    const uint64_t stream = opened(engine, operation);
    const uint64_t options[][2] = {
        {CHARON_OPTION_NO_DELAY, 1},
        {CHARON_OPTION_KEEP_ALIVE, 1},
        {CHARON_OPTION_LINGER, 0},
        {CHARON_OPTION_LINGER, CHARON_LINGER_OFF},
        {CHARON_OPTION_RECEIVE_BUFFER, 65536},
        {CHARON_OPTION_SEND_BUFFER, 65536},
        {CHARON_OPTION_TTL, 9}};
    for (size_t index = 0; index < sizeof options / sizeof options[0]; index++) {
        ok(charon_set_option(
            engine, stream, (uint32_t)options[index][0], options[index][1], TAG, &operation));
        (void)value(engine, operation);
    }
    CHECK(charon_set_option(engine, stream, 0, 1, TAG, &operation).kind == invalid);
    CHECK(
        charon_set_option(engine, stream, CHARON_OPTION_TTL, 256, TAG, &operation).kind == invalid);
    /* Closing would hold the engine up for a second. */
    CHECK(
        charon_set_option(engine, stream, CHARON_OPTION_LINGER, 1, TAG, &operation).kind ==
        CHARON_ERROR_UNSUPPORTED);
    ok(charon_file_close(engine, stream));
}

/* The bytes that the end of a pipe gives must be these. */
static void expect(const charon_engine *const engine, const uint64_t pipe, const char *const text) {
    uint64_t operation = 0;
    ok(charon_read(engine, pipe, CHARON_CURRENT_POSITION, 100, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(
        done.outcome == CHARON_COMPLETED && done.data_len == strlen(text) &&
        memcmp(done.data, text, done.data_len) == 0);
    charon_completion_free(&done);
}

static void lost(const charon_engine *const engine, const char *const path) {
    uint64_t operation = 0;
    uint64_t file = 0;
    const uint32_t create = CHARON_OPEN_WRITE | CHARON_OPEN_CREATE;
    ok(charon_file_open(engine, path, strlen(path), create, &file));
    ok(charon_file_close(engine, file));
    ok(charon_file_open(engine, path, strlen(path), CHARON_OPEN_READ, &file));
    const charon_error made = charon_pipe(engine, TAG, &operation);
    if (made.kind == CHARON_ERROR_UNSUPPORTED) {
        ok(charon_file_close(engine, file));
        return;
    }
    ok(made);
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED);
    const uint64_t reader = done.value;
    const uint64_t writer = done.second;
    charon_completion_free(&done);
    ok(charon_write(
        engine, writer, CHARON_CURRENT_POSITION, (const uint8_t *)"gone", 4, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_transfer(engine, reader, CHARON_CURRENT_POSITION, file, 0, 4, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_FAILED && done.transferred == 0);
    // A system that moves the bytes itself refuses before it takes them.
    if (done.effect == CHARON_EFFECT_NONE) {
        CHECK(done.lost == 0);
        expect(engine, reader, "gone");
    } else {
        CHECK(done.effect == CHARON_EFFECT_PARTIAL_LOSS && done.lost == 4);
    }
    charon_completion_free(&done);
    ok(charon_file_close(engine, writer));
    ok(charon_file_close(engine, reader));
    ok(charon_file_close(engine, file));
}

static void pipes(const charon_engine *const engine) {
    uint64_t operation = 0;
    uint64_t readers[2];
    uint64_t writers[2];
    for (size_t index = 0; index < 2; index++) {
        const charon_error made = charon_pipe(engine, TAG, &operation);
        if (made.kind == CHARON_ERROR_UNSUPPORTED) {
            return;
        }
        ok(made);
        charon_completion done = take(engine, operation);
        CHECK(done.outcome == CHARON_COMPLETED && done.value != 0 && done.second != 0);
        readers[index] = done.value;
        writers[index] = done.second;
        charon_completion_free(&done);
    }
    ok(charon_write(
        engine, writers[0], CHARON_CURRENT_POSITION, (const uint8_t *)"pipe", 4, TAG, &operation));
    (void)value(engine, operation);
    const charon_error copied = charon_tee(engine, readers[0], writers[1], 100, TAG, &operation);
    if (copied.kind != CHARON_ERROR_UNSUPPORTED) {
        ok(copied);
        (void)value(engine, operation);
        expect(engine, readers[1], "pipe");
        ok(charon_splice(
            engine,
            readers[0],
            CHARON_CURRENT_POSITION,
            writers[1],
            CHARON_CURRENT_POSITION,
            100,
            TAG,
            &operation));
        (void)value(engine, operation);
        expect(engine, readers[1], "pipe");
        ok(charon_write(
            engine,
            writers[0],
            CHARON_CURRENT_POSITION,
            (const uint8_t *)"pipe",
            4,
            TAG,
            &operation));
        (void)value(engine, operation);
    }
    ok(charon_transfer(
        engine,
        readers[0],
        CHARON_CURRENT_POSITION,
        writers[1],
        CHARON_CURRENT_POSITION,
        100,
        TAG,
        &operation));
    (void)value(engine, operation);
    expect(engine, readers[1], "pipe");
    for (size_t index = 0; index < 2; index++) {
        ok(charon_file_close(engine, writers[index]));
        ok(charon_file_close(engine, readers[index]));
    }
}

/* The child is this program, which main() lets wait for its input. */
static uint64_t
spawned(const charon_engine *const engine, const char *const program, const uint64_t input) {
    static const char arguments[] = "child\0two words";
    static const char environment[] = "CHARON_CODE=9\0CHARON_CODE=7";
    const charon_command command = {
        .program = program,
        .program_len = strlen(program),
        .arguments = arguments,
        .arguments_len = sizeof arguments,
        .environment = environment,
        .environment_len = sizeof environment,
        .input = input,
        .flags = CHARON_SPAWN_INHERIT_ENVIRONMENT};
    uint64_t operation = 0;
    ok(charon_spawn(engine, &command, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.carries == CHARON_CARRIES_CHILD);
    CHECK(done.second != 0);
    const uint64_t child = done.value;
    charon_completion_free(&done);
    return child;
}

static void processes(const charon_engine *const engine, const char *const program) {
    uint64_t operation = 0;
    charon_command command = {
        .program = program,
        .program_len = strlen(program),
        .arguments = "no end",
        .arguments_len = 6};
    CHECK(charon_spawn(engine, NULL, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_spawn(engine, &command, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
    command.arguments_len = 0;
    command.flags = 2;
    CHECK(charon_spawn(engine, &command, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);

    const uint64_t child = spawned(engine, program, 0);
    CHECK(charon_child_signal(engine, child, 0).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_child_signal(engine, child, 99).kind == CHARON_ERROR_INVALID_INPUT);
    for (uint32_t observe = CHARON_WAIT_OBSERVE + 1; observe-- > 0;) {
        ok(charon_wait_child(engine, child, observe, TAG, &operation));
        charon_completion done = take(engine, operation);
        CHECK(done.outcome == CHARON_COMPLETED && done.carries == CHARON_CARRIES_EXIT);
        CHECK(done.value == 7 && done.second == 0);
        charon_completion_free(&done);
    }
    CHECK(charon_child_release(engine, child).kind == CHARON_ERROR_BAD_DESCRIPTOR);

    ok(charon_pipe(engine, TAG, &operation));
    charon_completion done = take(engine, operation);
    const uint64_t writer = done.second;
    const uint64_t waiting = spawned(engine, program, done.value);
    CHECK(charon_file_close(engine, done.value).kind == CHARON_ERROR_BAD_DESCRIPTOR);
    charon_completion_free(&done);
    ok(charon_child_signal(engine, waiting, CHARON_SIGNAL_KILL));
    ok(charon_wait_child(engine, waiting, 0, TAG, &operation));
    done = take(engine, operation);
#ifdef _WIN32
    CHECK(done.value == 1 && done.second == 0);
#else
    CHECK(done.value == 0 && done.second == 9);
#endif
    charon_completion_free(&done);
    ok(charon_file_close(engine, writer));
}

static const uint32_t SIGNALS[] = {CHARON_SIGNAL_TERMINATE, CHARON_SIGNAL_QUIT};

/* main() blocked them before any thread started. */
/* The bytes at the start of a granule. */
static void holds(
    const charon_engine *const engine,
    const uint64_t reservation,
    const uint32_t granule,
    const char *const text) {
    uint64_t operation = 0;
    ok(charon_read_memory(engine, reservation, granule, strlen(text), TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.data_len == strlen(text));
    CHECK(memcmp(done.data, text, done.data_len) == 0);
    charon_completion_free(&done);
}

static uint32_t moved(const charon_engine *const engine, const uint64_t operation) {
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.data == NULL);
    const uint32_t transferred = done.transferred;
    charon_completion_free(&done);
    return transferred;
}

static void memory(const charon_engine *const engine, const char *const base) {
    enum { GRANULE = 65536 };
    char path[512];
    CHECK(snprintf(path, sizeof path, "%s.memory", base) < (int)sizeof path);
    uint64_t memory = 0;
    uint64_t operation = 0;
    CHECK(
        charon_reserve(engine, 3, 1, CHARON_RESERVE_MEMORY, &memory).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_reserve(engine, GRANULE, 1, 2, &memory).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_reserve(engine, GRANULE, 1, CHARON_RESERVE_MEMORY, NULL).kind ==
        CHARON_ERROR_INVALID_INPUT);
    ok(charon_reserve(engine, GRANULE, 4, CHARON_RESERVE_MEMORY, &memory));
    CHECK(
        charon_commit(engine, memory + 1, 0, 1, TAG, &operation).kind ==
        CHARON_ERROR_BAD_DESCRIPTOR);
    CHECK(charon_commit(engine, memory, 0, 0, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
    ok(charon_commit(engine, memory, 0, 2, TAG, &operation));
    (void)moved(engine, operation);

    const uint8_t text[] = "memory";
    ok(charon_write_memory(engine, memory, 0, text, 6, TAG, &operation));
    CHECK(moved(engine, operation) == 6);
    holds(engine, memory, 0, "memory");
    CHECK(
        charon_read_memory(engine, memory, 3, 1, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_read_memory(engine, memory, 0, GRANULE + 1, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    ok(charon_advise_memory(engine, memory, 0, CHARON_MEMORY_WILL_NEED, TAG, &operation));
    (void)moved(engine, operation);
    CHECK(
        charon_advise_memory(engine, memory, 0, 0, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);

    uint64_t file = 0;
    ok(charon_file_open(
        engine,
        path,
        strlen(path),
        CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_TRUNCATE,
        &file));
    ok(charon_write_from_memory(engine, file, 0, memory, 0, 6, TAG, &operation));
    CHECK(moved(engine, operation) == 6);
    ok(charon_read_to_memory(engine, file, 0, memory, 1, TAG, &operation));
    CHECK(moved(engine, operation) == 6);
    holds(engine, memory, 1, "memory");

    /* A granule with a file behind it. */
    uint64_t mapped = 0;
    ok(charon_reserve(engine, GRANULE, 1, CHARON_RESERVE_FILES, &mapped));
    ok(charon_truncate(engine, file, GRANULE, TAG, &operation));
    (void)moved(engine, operation);
    ok(charon_map(engine, mapped, 0, 1, file, 0, TAG, &operation));
    (void)moved(engine, operation);
    CHECK(
        charon_read_memory(engine, mapped, 0, 6, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
#ifdef __OpenBSD__
    /* It writes no file from an untouched page of the same file (docs/quirks.md, Q7). */
    const uint64_t source = memory;
#else
    const uint64_t source = mapped;
#endif
    ok(charon_write_from_memory(engine, file, GRANULE, source, 0, 6, TAG, &operation));
    CHECK(moved(engine, operation) == 6);
    ok(charon_unmap(engine, mapped, 0, 1, TAG, &operation));
    (void)moved(engine, operation);
    ok(charon_read_to_memory(engine, file, GRANULE, memory, 0, TAG, &operation));
    CHECK(moved(engine, operation) == 6);
    holds(engine, memory, 0, "memory");
    ok(charon_file_close(engine, file));
    CHECK(remove(path) == 0);

    ok(charon_decommit(engine, memory, 0, 2, TAG, &operation));
    (void)moved(engine, operation);
    CHECK(
        charon_read_memory(engine, memory, 0, 1, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
}

static void signals(const charon_engine *const engine) {
    uint64_t operation = 0;
    static const uint32_t wrong[] = {CHARON_SIGNAL_QUIT, CHARON_SIGNAL_KILL};
    CHECK(charon_block_signals(wrong, 2).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_block_signals(NULL, 1).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_wait_signal(engine, wrong, 2, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_wait_signal(engine, wrong, 0, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
    static const uint32_t open = CHARON_SIGNAL_INTERRUPT;
    CHECK(charon_wait_signal(engine, &open, 1, TAG, &operation).kind != CHARON_ERROR_NONE);

    ok(charon_wait_signal(engine, SIGNALS, 2, TAG, &operation));
    ok(charon_cancel(engine, operation));
    charon_completion done = take(engine, operation);
    charon_signal signal = {0};
    CHECK(done.outcome == CHARON_CANCELED && done.carries == CHARON_CARRIES_NOTHING);
    CHECK(charon_completion_signal(&done, &signal).kind == CHARON_ERROR_INVALID_INPUT);
    charon_completion_free(&done);

#ifndef _WIN32
    static const char shell[] = "/bin/sh";
    static const char arguments[] = "-c\0kill -TERM $PPID";
    const charon_command command = {
        .program = shell,
        .program_len = sizeof shell - 1,
        .arguments = arguments,
        .arguments_len = sizeof arguments};
    ok(charon_spawn(engine, &command, TAG, &operation));
    done = take(engine, operation);
    const uint64_t child = done.value;
    const uint64_t pid = done.second;
    charon_completion_free(&done);
    ok(charon_wait_signal(engine, SIGNALS, 2, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.carries == CHARON_CARRIES_SIGNAL);
    CHECK(done.value == CHARON_SIGNAL_TERMINATE && done.transferred == 0);
    CHECK(charon_completion_signal(&done, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    ok(charon_completion_signal(&done, &signal));
    CHECK(signal.signal == CHARON_SIGNAL_TERMINATE);
    CHECK(signal.known == 0 || signal.sender == pid);
#ifdef __linux__
    CHECK(signal.known == 1);
#endif
    charon_completion_free(&done);
    ok(charon_wait_child(engine, child, 0, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.value == 0 && done.second == 0);
    charon_completion_free(&done);
#endif
}

/* It was refused at once, or it failed. */
static void refused(
    const charon_engine *const engine,
    const charon_error started,
    const uint64_t *const operation) {
    if (started.kind == CHARON_ERROR_NONE) {
        charon_completion done = take(engine, *operation);
        CHECK(done.outcome == CHARON_FAILED);
        charon_completion_free(&done);
    }
}

/* A new entry changes a directory. */
static void directory_changes(const charon_engine *const engine, const char *const base) {
    char directory[512];
    char path[520];
    CHECK(snprintf(directory, sizeof directory, "%s.watched", base) < (int)sizeof directory);
    CHECK(snprintf(path, sizeof path, "%s/new", directory) < (int)sizeof path);
    uint64_t operation = 0;
    uint64_t watched = 0;
    ok(charon_create_directory(engine, 0, directory, strlen(directory), TAG, &operation));
    (void)value(engine, operation);
    ok(charon_file_open(engine, directory, strlen(directory), CHARON_OPEN_READ, &watched));
    const charon_error started =
        charon_watch(engine, watched, CHARON_CHANGE_WRITE, TAG, &operation);
#if defined(_WIN32) || defined(__APPLE__) || defined(__FreeBSD__)
    ok(started);
#endif
    uint64_t file = 0;
    ok(charon_file_open(engine, path, strlen(path), CHARON_OPEN_WRITE | CHARON_OPEN_CREATE, &file));
    if (started.kind == CHARON_ERROR_NONE) {
        CHECK(value(engine, operation) == CHARON_CHANGE_WRITE);
    } else {
        CHECK(started.kind == CHARON_ERROR_UNSUPPORTED);
    }
    ok(charon_file_close(engine, file));
    ok(charon_file_close(engine, watched));
    CHECK(remove(path) == 0);
    ok(charon_remove_directory(engine, 0, directory, strlen(directory), TAG, &operation));
    (void)value(engine, operation);
}

/* Commands by their numbers. This library is built without charon_hazmat. */
static void raw(const charon_engine *const engine, const char *const base) {
    enum { GET_FLAGS = 3 };
    uint64_t file = 0;
    uint64_t operation = 0;
    const uint8_t payload[16] = {0};
    uint8_t bytes[4] = {0};
    ok(charon_file_open(engine, base, strlen(base), CHARON_OPEN_WRITE | CHARON_OPEN_CREATE, &file));
    const charon_error started = charon_fcntl(engine, file, GET_FLAGS, NULL, TAG, &operation);
#ifdef _WIN32
    CHECK(started.kind == CHARON_ERROR_UNSUPPORTED);
#else
    ok(started);
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && (done.transferred & 3) == 1);
    charon_completion_free(&done);
    ok(charon_unsafe_fcntl(
        engine, file, GET_FLAGS, CHARON_ARGUMENT_NONE, 0, NULL, 0, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.data_len == 0);
    charon_completion_free(&done);
#endif
    CHECK(
        charon_unsafe_fcntl(
            engine, file, GET_FLAGS, CHARON_ARGUMENT_READ_WRITE + 1, 0, NULL, 0, TAG, &operation)
            .kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_unsafe_fcntl(
            engine, file, GET_FLAGS, CHARON_ARGUMENT_NONE, 0, bytes, 4, TAG, &operation)
            .kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_unsafe_ioctl(engine, file, 0, CHARON_ARGUMENT_WRITE, 0, bytes, 4, TAG, &operation)
            .kind == CHARON_ERROR_UNSUPPORTED);
    CHECK(
        charon_unsafe_uring_command(engine, file, 0, payload, 16, bytes, 4, TAG, &operation).kind ==
        CHARON_ERROR_UNSUPPORTED);
    CHECK(
        charon_unsafe_uring_command(engine, file, 0, payload, 15, NULL, 0, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    ok(charon_file_close(engine, file));
}

/* A change of a file, and what every system refuses. */
static void devices(const charon_engine *const engine, const char *const base) {
    enum { INVALID = CHARON_ERROR_INVALID_INPUT };
    char path[512];
    CHECK(snprintf(path, sizeof path, "%s.devices", base) < (int)sizeof path);
    uint64_t file = 0;
    uint64_t operation = 0;
    ok(charon_file_open(
        engine,
        path,
        strlen(path),
        CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_TRUNCATE,
        &file));

    CHECK(charon_watch(engine, file, 1U << 7, TAG, &operation).kind == INVALID);
    const charon_error watched =
        charon_watch(engine, file, CHARON_CHANGE_WRITE | CHARON_CHANGE_DELETE, TAG, &operation);
    if (watched.kind == CHARON_ERROR_NONE) {
        const uint64_t watch = operation;
        ok(charon_write(engine, file, 0, (const uint8_t *)"new", 3, TAG, &operation));
        uint64_t changes = 0;
        for (int index = 0; index < 2; index++) {
            charon_completion done = {0};
            ok(charon_wait(engine, LIMIT, &done));
            CHECK(done.outcome == CHARON_COMPLETED);
            changes |= done.operation == watch ? done.value : 0;
            charon_completion_free(&done);
        }
        CHECK(changes == CHARON_CHANGE_WRITE);
    } else {
        CHECK(watched.kind == CHARON_ERROR_UNSUPPORTED);
    }

    charon_serial settings = {.baud = 9600, .data_bits = 8, .stop_bits = 1};
    CHECK(charon_serial_configure(engine, file, NULL, TAG, &operation).kind == INVALID);
    settings.data_bits = 9;
    CHECK(charon_serial_configure(engine, file, &settings, TAG, &operation).kind == INVALID);
    settings.data_bits = 8;
    settings.baud = 0;
    CHECK(charon_serial_configure(engine, file, &settings, TAG, &operation).kind == INVALID);
    CHECK(charon_serial_discard(engine, file, 0, TAG, &operation).kind == INVALID);
    CHECK(charon_serial_exclusive(engine, file, 2, TAG, &operation).kind == INVALID);
    CHECK(charon_serial_wait(engine, file, 1U << 1, TAG, &operation).kind == INVALID);
    CHECK(charon_i2c_select(engine, file, 128, TAG, &operation).kind == INVALID);
    CHECK(charon_i2c_transfer(engine, file, 8, 0, 0, TAG, &operation).kind == INVALID);
    CHECK(
        charon_i2c_transfer(engine, file, CHARON_SMBUS_SEND_BYTE, 0, 256, TAG, &operation).kind ==
        INVALID);
    CHECK(
        charon_i2c_transfer(engine, file, CHARON_SMBUS_READ_BYTE, 1, 1, TAG, &operation).kind ==
        INVALID);
    /* A file is neither of them. The engine or the system says so. */
    refused(engine, charon_serial_drain(engine, file, TAG, &operation), &operation);
    refused(engine, charon_i2c_functions(engine, file, TAG, &operation), &operation);
    refused(engine, charon_fence_wait(engine, file, TAG, &operation), &operation);
    ok(charon_file_close(engine, file));
    CHECK(remove(path) == 0);

    /* The controlling end of a terminal stands for its line. */
    static const char terminal[] = "/dev/ptmx";
    if (charon_file_open(
            engine, terminal, strlen(terminal), CHARON_OPEN_READ | CHARON_OPEN_WRITE, &file)
            .kind != CHARON_ERROR_NONE) {
        return;
    }
    settings.baud = 19200;
    const charon_error set = charon_serial_configure(engine, file, &settings, TAG, &operation);
#ifdef __linux__
    ok(set);
    (void)value(engine, operation);
    ok(charon_serial_discard(
        engine, file, CHARON_SERIAL_RECEIVED | CHARON_SERIAL_UNSENT, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_serial_exclusive(engine, file, 1, TAG, &operation));
    (void)value(engine, operation);
    ok(charon_serial_drain(engine, file, TAG, &operation));
    (void)value(engine, operation);
#else
    if (set.kind == CHARON_ERROR_NONE) {
        charon_completion done = take(engine, operation);
        charon_completion_free(&done);
    }
#endif
    ok(charon_file_close(engine, file));
}

/* Operations that run one after another. */
static void chains(const charon_engine *const engine, const char *const path) {
    charon_engine *chain = NULL;
    uint64_t file = 0;
    const uint32_t flags = CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE;
    ok(charon_file_open(engine, path, strlen(path), flags, &file));
    uint64_t operations[3] = {0};
    uint8_t yes = 0;
    CHECK(charon_chain_new(NULL).kind == CHARON_ERROR_INVALID_INPUT);
    ok(charon_chain_new(&chain));
    /* It only collects operations. */
    CHECK(charon_engine_supports(chain, "Read", 4, &yes).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_chain_submit(engine, engine, operations, 1).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_chain_submit(engine, chain, operations, 0).kind == CHARON_ERROR_INVALID_INPUT);

    operations[0] = 1;
    ok(charon_write(chain, file, 0, (const uint8_t *)"chain", 5, TAG, &operations[0]));
    CHECK(operations[0] == 0);
    ok(charon_sync(chain, file, 1, TAG, &operations[0]));
    ok(charon_read(chain, file, 0, 5, TAG, &operations[0]));
    /* The wrong count refuses all and empties the chain. */
    CHECK(charon_chain_submit(engine, chain, operations, 2).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_chain_submit(engine, chain, operations, 3).kind == CHARON_ERROR_INVALID_INPUT);
    ok(charon_write(chain, file, 0, (const uint8_t *)"chain", 5, TAG, &operations[0]));
    ok(charon_sync(chain, file, 1, TAG, &operations[0]));
    ok(charon_read(chain, file, 0, 5, TAG, &operations[0]));
    ok(charon_chain_submit(engine, chain, operations, 3));
    for (int index = 0; index < 3; ++index) {
        charon_completion done = take(engine, operations[index]);
        CHECK(done.outcome == CHARON_COMPLETED && done.tag == TAG);
        CHECK(index < 2 || (done.data_len == 5 && memcmp(done.data, "chain", 5) == 0));
        charon_completion_free(&done);
    }

    ok(charon_sleep(chain, UINT64_C(600000000000), TAG, &operations[0]));
    ok(charon_deadline(chain, 1000000, TAG, &operations[0]));
    const charon_error started = charon_chain_submit(engine, chain, operations, 2);
    ok(charon_engine_supports(engine, "LinkTimeout", 11, &yes));
    CHECK(yes ? started.kind == 0 : started.kind == CHARON_ERROR_UNSUPPORTED);
    for (int index = 0; yes && index < 2; ++index) {
        charon_completion next = {0};
        ok(charon_wait(engine, LIMIT, &next));
        const int slept = next.operation == operations[0];
        CHECK(slept ? next.outcome == CHARON_CANCELED : next.outcome == CHARON_COMPLETED);
        charon_completion_free(&next);
    }
    CHECK(charon_cancel_tag(engine, TAG).kind == CHARON_ERROR_NOT_FOUND);
    ok(charon_sleep(chain, UINT64_C(600000000000), TAG, &operations[0]));
    ok(charon_sync(chain, file, 1, TAG, &operations[0]));
    ok(charon_chain_submit(engine, chain, operations, 2));
    ok(charon_cancel_tag(engine, TAG));
    for (int index = 0; index < 2; ++index) {
        charon_completion next = {0};
        ok(charon_wait(engine, LIMIT, &next));
        CHECK(next.outcome == CHARON_CANCELED);
        charon_completion_free(&next);
    }
    CHECK(charon_deadline(engine, 1, TAG, &operations[0]).kind == CHARON_ERROR_INVALID_INPUT);
    charon_engine_free(&chain);
    CHECK(chain == NULL);
    ok(charon_file_close(engine, file));
}

static void words(const charon_engine *const engine) {
    charon_word *word = NULL;
    uint32_t number = 0;
    uint64_t operation = 0;
    CHECK(charon_word_new(0, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_word_load(NULL, &number).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_word_wake(engine, NULL, 1, TAG, &operation).kind == CHARON_ERROR_INVALID_INPUT);
    ok(charon_word_new(UINT32_MAX, &word));
    CHECK(charon_word_load(word, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    ok(charon_word_add(word, 8, &number));
    CHECK(number == UINT32_MAX);
    ok(charon_word_add(word, 1, NULL));
    ok(charon_word_load(word, &number));
    CHECK(number == 8);

    /* Another value than the expected one ends the wait. */
    ok(charon_word_wait(engine, word, 7, TAG, &operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_FAILED && done.error.kind == CHARON_ERROR_WOULD_BLOCK);
    charon_completion_free(&done);
    /* Nobody waits. */
    ok(charon_word_wake(engine, word, 5, TAG, &operation));
    CHECK(value(engine, operation) == 0);

    uint64_t wait = 0;
    ok(charon_word_wait(engine, word, 8, TAG, &wait));
    ok(charon_word_store(word, 9));
    /* The wait begins at some time. It sees the new value, or a wake finds it. */
    for (;;) {
        charon_completion next = {0};
        ok(charon_word_wake(engine, word, 5, TAG, &operation));
        ok(charon_wait(engine, LIMIT, &next));
        const int ended = next.operation == wait;
        const int found = next.operation == operation && next.value == 1;
        CHECK(
            !ended || next.outcome == CHARON_COMPLETED ||
            next.error.kind == CHARON_ERROR_WOULD_BLOCK);
        charon_completion_free(&next);
        if (ended || found) {
            ok(charon_wait(engine, LIMIT, &next));
            CHECK(next.operation == (ended ? operation : wait));
            charon_completion_free(&next);
            break;
        }
    }
    charon_word_free(&word);
    CHECK(word == NULL);
    charon_word_free(&word);
    charon_word_free(NULL);
}

/* Each operation ends once, also if it ends as it is canceled. */
static void cancel_races(const charon_engine *const engine) {
    charon_completion done;
    for (uint64_t turn = 0; turn < 200; ++turn) {
        uint64_t operation = 0;
        ok(charon_sleep(engine, turn * 1000, TAG, &operation));
        const uint32_t asked = charon_cancel(engine, operation).kind;
        CHECK(asked == CHARON_ERROR_NONE || asked == CHARON_ERROR_NOT_FOUND);
        done = take(engine, operation);
        CHECK(
            done.outcome == CHARON_COMPLETED ||
            (done.outcome == CHARON_CANCELED && asked == CHARON_ERROR_NONE));
        charon_completion_free(&done);
        CHECK(charon_cancel(engine, operation).kind == CHARON_ERROR_NOT_FOUND);
    }
    CHECK(charon_wait(engine, 0, &done).kind == CHARON_ERROR_TIMED_OUT);
}

static void named_pipes(const charon_engine *const engine) {
    enum { BOTH = CHARON_OPEN_READ | CHARON_OPEN_WRITE };
    static const char name[] = "\\\\.\\pipe\\charon-c-client";
    const size_t len = strlen(name);
    uint64_t server = 0;
    uint64_t operation = 0;
    CHECK(charon_pipe_server(engine, name, len, 0, &server).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(charon_pipe_server(engine, name, len, BOTH, NULL).kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_pipe_server(engine, name, len, BOTH | CHARON_OPEN_CREATE, &server).kind ==
        CHARON_ERROR_INVALID_INPUT);
#ifdef _WIN32
    ok(charon_pipe_server(engine, name, len, BOTH | CHARON_OPEN_EXCLUSIVE, &server));
    uint64_t second = 0;
    CHECK(
        charon_pipe_server(engine, name, len, BOTH | CHARON_OPEN_EXCLUSIVE, &second).kind !=
        CHARON_ERROR_NONE);
    /* A canceled wait leaves the server as it was. */
    ok(charon_pipe_connect(engine, server, TAG, &operation));
    ok(charon_cancel(engine, operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_CANCELED);
    charon_completion_free(&done);
    for (int turn = 0; turn < 2; turn++) {
        uint64_t client = 0;
        ok(charon_pipe_connect(engine, server, TAG, &operation));
        ok(charon_file_open(engine, name, len, BOTH, &client));
        CHECK(value(engine, operation) == 0);
        ok(charon_write(
            engine, client, CHARON_CURRENT_POSITION, (const uint8_t *)"hello", 5, TAG, &operation));
        done = take(engine, operation);
        CHECK(done.outcome == CHARON_COMPLETED && done.transferred == 5);
        charon_completion_free(&done);
        ok(charon_read(engine, server, CHARON_CURRENT_POSITION, 16, TAG, &operation));
        done = take(engine, operation);
        CHECK(done.data_len == 5 && memcmp(done.data, "hello", 5) == 0);
        charon_completion_free(&done);
        ok(charon_pipe_disconnect(engine, server, TAG, &operation));
        CHECK(value(engine, operation) == 0);
        ok(charon_file_close(engine, client));
    }
    ok(charon_file_close(engine, server));
#else
    CHECK(charon_pipe_server(engine, name, len, BOTH, &server).kind == CHARON_ERROR_UNSUPPORTED);
    CHECK(charon_pipe_connect(engine, 1, TAG, &operation).kind != CHARON_ERROR_NONE);
    CHECK(charon_pipe_disconnect(engine, 1, TAG, &operation).kind != CHARON_ERROR_NONE);
#endif
}

int main(const int count, char *const *const arguments) {
    if (count == 3 && strcmp(arguments[1], "child") == 0) {
        const char *const code = getenv("CHARON_CODE");
        CHECK(getchar() == EOF && strcmp(arguments[2], "two words") == 0 && code != NULL);
        return (int)strtol(code, NULL, 10);
    }
    CHECK(count == 2);
    CHECK(charon_abi_version() == CHARON_ABI_VERSION);
    ok(charon_block_signals(SIGNALS, 2));
    charon_engine *engine = NULL;
    const charon_config signaled = {
        .size = (uint32_t)sizeof signaled,
        .quirks = CHARON_QUIRK_SIGNAL_WAIT_MAY_BLOCK | CHARON_QUIRK_CONSOLE_END_NOTIFY_ONLY};
    ok(charon_engine_new(&signaled, &engine));
    signals(engine);
    charon_engine_free(&engine);

    ok(charon_engine_new(NULL, &engine));
    refusals(engine);
    charon_engine_free(&engine);

    const charon_config lazy = {
        .size = (uint32_t)sizeof lazy,
        .quirks = CHARON_QUIRK_LAZY_COMMIT | CHARON_QUIRK_MAP_MAY_LOSE_GRANULES |
                  CHARON_QUIRK_DECOMMIT_MAY_LOSE_GRANULES |
                  CHARON_QUIRK_OPEN_MAY_MODIFY_AT_FD_LIMIT};
    ok(charon_engine_new(&lazy, &engine));
    memory(engine, arguments[1]);
    charon_engine_free(&engine);

    /* Windows reads and writes a pipe only with this quirk. */
    const charon_config waiting = {
        .size = (uint32_t)sizeof waiting, .quirks = CHARON_QUIRK_POOL_MAY_WAIT};
    ok(charon_engine_new(&waiting, &engine));
    pipes(engine);
    lost(engine, arguments[1]);
    named_pipes(engine);
    words(engine);
    directory_changes(engine, arguments[1]);
    devices(engine, arguments[1]);
    raw(engine, arguments[1]);
    charon_engine_free(&engine);

    const charon_config config = {
        .size = (uint32_t)sizeof config,
        .quirks = CHARON_QUIRK_OFFLOAD_MAY_BLOCK | CHARON_QUIRK_DNS_MAY_BLOCK |
                  CHARON_QUIRK_COPY_ZERO_COPY_SEND | CHARON_QUIRK_OPEN_MAY_MODIFY_AT_FD_LIMIT};
    ok(charon_engine_new(&config, &engine));
    files(engine, arguments[1]);
    chains(engine, arguments[1]);
    paths(engine, arguments[1]);
    vectored(engine, arguments[1]);
    sockets(engine);
    streams();
    passing(arguments[1]);
    datagrams(engine);
    names_and_options(engine);
    details(engine);
    setups(engine);
    cancel_races(engine);
    processes(engine, arguments[0]);

    uint64_t operation = 0;
    ok(charon_sleep(engine, UINT64_C(3600000000000), TAG, &operation));
    ok(charon_cancel(engine, operation));
    charon_completion done = take(engine, operation);
    CHECK(done.outcome == CHARON_CANCELED && done.effect == CHARON_EFFECT_NONE);
    charon_completion_free(&done);
    CHECK(charon_cancel(engine, operation).kind == CHARON_ERROR_NOT_FOUND);

    uint64_t number = 21;
    ok(charon_offload(engine, CHARON_OFFLOAD_LOCAL, twice, &number, TAG, &operation));
    done = take(engine, operation);
    CHECK(done.outcome == CHARON_COMPLETED && done.value == 42 && number == 42);
    charon_completion_free(&done);
    CHECK(
        charon_offload(engine, 0, twice, &number, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(
        charon_offload(engine, 4, twice, &number, TAG, &operation).kind ==
        CHARON_ERROR_INVALID_INPUT);
    /* Only a library with the feature `rayon` has the place. */
    const uint32_t rayon = charon_scoped_offload(engine, CHARON_OFFLOAD_RAYON, NULL, 0).kind;
    CHECK(rayon == CHARON_ERROR_UNSUPPORTED || rayon == CHARON_ERROR_NONE);
    ok(charon_scoped_offload(engine, CHARON_OFFLOAD_LOCAL, NULL, 0));

    /* The numbers are on this stack, one call has no function, and none has a completion. */
    uint64_t numbers[] = {1, 2, 3};
    charon_call calls[] = {
        {.function = twice, .context = &numbers[0]},
        {.function = NULL},
        {.function = twice, .context = &numbers[1]},
        {.function = twice, .context = &numbers[2]}};
    CHECK(
        charon_scoped_offload(engine, CHARON_OFFLOAD_LOCAL, calls, 4).kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(calls[1].error.kind == CHARON_ERROR_INVALID_INPUT);
    CHECK(calls[0].result == 2 && calls[2].result == 4 && calls[3].result == 6);
    CHECK(numbers[0] == 2 && numbers[1] == 4 && numbers[2] == 6);
    CHECK(charon_wait(engine, 0, &done).kind == CHARON_ERROR_TIMED_OUT);

    /* After a shutdown the last completion still arrives, and then nothing more.
     */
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
