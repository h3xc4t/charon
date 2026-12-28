# Go quickstart

Needs Go 1.27 or later and a C compiler, because the binding uses cgo. It links
to the C library of the [release](https://github.com/h3xc4t/charon/releases). In
an empty directory:

```sh
go mod init hello
go get github.com/h3xc4t/charon/bindings/go@v0.1.0
SYSTEM=linux-x64   # or another of the release, such as linux-musl-arm64 or darwin-arm64
mkdir native
curl -fsSL https://github.com/h3xc4t/charon/releases/download/v0.1.0/charon-c-0.1.0-$SYSTEM.tar.gz |
  tar xz -C native --strip-components 1
```

Put this in `main.go`:

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func run(ctx context.Context) error {
	engine, err := charon.New(charon.Config{})
	if err != nil {
		return err
	}
	defer engine.Close()

	mode := charon.ForReading | charon.ForWriting | charon.Create | charon.Truncate
	file, err := engine.Open("notes.txt", mode)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.WriteAt(ctx, []byte("hello from charon\n"), 0); err != nil {
		return err
	}
	buffer := make([]byte, 64)
	n, err := file.ReadAt(ctx, buffer, 0)
	if err != nil {
		return err
	}
	fmt.Print(string(buffer[:n]))

	// The end of the context cancels the operation.
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := engine.Sleep(short, time.Minute); !errors.Is(err, charon.Canceled) {
		return fmt.Errorf("unexpected: %w", err)
	}
	fmt.Println("canceled after 100 ms")
	return nil
}

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}
```

```sh
LIB=$PWD/native/lib
CGO_LDFLAGS="-L$LIB -Wl,-rpath,$LIB" go run .
```

A call blocks its goroutine and not a thread, so run many at once with `go`.

Next: the [Go binding](../../bindings/go/README.md).
