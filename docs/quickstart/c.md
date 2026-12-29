# C quickstart

Needs a C11 compiler. In an empty directory, unpack the package for your
system from the [release](https://github.com/h3xc4t/charon/releases):

```sh
SYSTEM=linux-x64   # or another of the release, such as linux-musl-arm64 or darwin-arm64
curl -fsSL https://github.com/h3xc4t/charon/releases/download/v0.1.2/charon-c-0.1.2-$SYSTEM.tar.gz |
  tar xz --strip-components 1
```

Put this in `hello.c`:

```c
#include <charon.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Every call returns its error by value. */
static void check(charon_error error) {
    if (error.kind != 0) {
        fprintf(stderr, "%s (system code %d)\n", charon_error_name(error.kind), (int)error.os_code);
        exit(1);
    }
}

int main(void) {
    const char text[] = "hello from charon\n";
    const uint32_t modes =
        CHARON_OPEN_READ | CHARON_OPEN_WRITE | CHARON_OPEN_CREATE | CHARON_OPEN_TRUNCATE;
    charon_engine *engine = NULL;
    charon_completion done;
    uint64_t file, operation;

    check(charon_engine_new(NULL, &engine));
    check(charon_file_open(engine, "notes.txt", strlen("notes.txt"), modes, &file));

    /* Each accepted operation ends in one completion. The tag, here 1 or 2, is yours. */
    check(charon_write(engine, file, 0, (const uint8_t *)text, strlen(text), 1, &operation));
    check(charon_wait(engine, CHARON_FOREVER, &done));
    check(done.error);
    charon_completion_free(&done);

    check(charon_read(engine, file, 0, 64, 2, &operation));
    check(charon_wait(engine, CHARON_FOREVER, &done));
    check(done.error);
    fwrite(done.data, 1, done.data_len, stdout);
    charon_completion_free(&done); /* It owned the bytes. */
    check(charon_file_close(engine, file));

    /* A canceled operation has its completion too. */
    check(charon_sleep(engine, UINT64_C(60000000000), 3, &operation));
    if (charon_wait(engine, UINT64_C(100000000), &done).kind == CHARON_ERROR_TIMED_OUT) {
        check(charon_cancel(engine, operation));
        check(charon_wait(engine, CHARON_FOREVER, &done));
        if (done.outcome == CHARON_CANCELED) puts("canceled after 100 ms");
    }
    charon_completion_free(&done);
    charon_engine_free(&engine);
    return 0;
}
```

```sh
cc -std=c11 -Ic/include hello.c -Llib -lcharon_c -Wl,-rpath,"$PWD/lib" -o hello
./hello
```

Next: the [contract of the C API](../../bindings/c/README.md#contract), and
[`charon.h`](../../bindings/c/include/charon.h), which documents each function.
