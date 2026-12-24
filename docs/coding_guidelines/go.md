# Go guidelines

Write for Go 1.27 and keep 1.26 working. The Go team supports the last two releases. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | One-field structs with an unexported field, sealed interfaces |
| Compile-time evaluation | Constant array lengths |
| Lint | `go vet`, golangci-lint |
| Proof | None |
| Test | `go test -race`, fuzzing |
| Debug assertion | None |
| Runtime error | An `error` value |

Go has no closed unions, no move checking and no constructor that callers must use. Linters cover part of this.

## 2. Project baseline

```yaml
version: "2"
linters:
  default: none
  enable: [bodyclose, copyloopvar, depguard, errcheck, errorlint, exhaustive, forbidigo, gochecksumtype, gosec, govet, ineffassign, nilerr, nolintlint, revive, staticcheck, unconvert, unused, wrapcheck]
  settings:
    errcheck: { check-type-assertions: true, check-blank: true }
    exhaustive: { default-signifies-exhaustive: false }
    gochecksumtype: { default-signifies-exhaustive: false }
    govet: { enable-all: true, disable: [fieldalignment] }
    nolintlint: { require-explanation: true, require-specific: true }
    forbidigo: { forbid: [{ pattern: '^panic$', msg: return an error }] }
    depguard:
      rules:
        ffi:
          files: ["!**/internal/ffi/**"]
          deny:
            - { pkg: C, desc: cgo stays in internal/ffi }
            - { pkg: unsafe, desc: unsafe stays in internal/ffi }
```

Format with `gofmt`. A `//nolint` names its linter and gives a reason: `nolintlint` checks both.

## 3. Types and state

```go
// Package charon wraps the charon C ABI.
package charon

import (
	"errors"
	"math/bits"
)

// FileOffset is a position in a file, in bytes.
type FileOffset struct{ bytes uint64 }

// ByteCount is a length in bytes.
type ByteCount struct{ bytes uint32 }

// ErrRange reports an offset and length past the end of the 64-bit range.
var ErrRange = errors.New("charon: read ends past the 64-bit range")

// ReadEnd returns the offset after the last byte read.
func ReadEnd(offset FileOffset, length ByteCount) (FileOffset, error) {
	end, carry := bits.Add64(offset.bytes, uint64(length.bytes), 0)
	if carry != 0 {
		return FileOffset{}, ErrRange
	}
	return FileOffset{bytes: end}, nil
}

// Outcome is Completed, Cancelled or Failed.
//
//sumtype:decl
type Outcome interface{ outcome() }

// Completed reports a finished read.
type Completed struct{ Transferred ByteCount }

// Cancelled reports a read stopped after Partial bytes.
type Cancelled struct{ Partial ByteCount }

// Failed keeps the raw code of the operating system.
type Failed struct{ RawOSError int32 }

func (Completed) outcome() {}
func (Cancelled) outcome() {}
func (Failed) outcome()    {}

// Transferred returns the bytes that reached the buffer.
func Transferred(outcome Outcome) ByteCount {
	switch o := outcome.(type) {
	case Completed:
		return o.Transferred
	case Cancelled:
		return o.Partial
	case Failed:
		return ByteCount{}
	}
	return ByteCount{}
}
```

- `type A uint64` accepts any untyped constant and converts freely. A struct with an unexported field does not.
- An unexported method seals the interface to its package.
- `gochecksumtype` reads the `//sumtype:decl` comment and reports a missing case. The compiler does not.
- The zero value of an exported struct always exists. Make it valid, or refuse it in each method.

## 4. Compile-time evaluation

```go
// Package ffi mirrors the records of charon.h.
package ffi

import "unsafe"

// ReadArgs mirrors charon_read_args.
type ReadArgs struct {
	Offset   uint64
	Length   uint32
	Reserved uint32
}

// An array length must be a non-negative constant, so any other size fails to compile.
var (
	_ [unsafe.Sizeof(ReadArgs{}) - 16]struct{}
	_ [16 - unsafe.Sizeof(ReadArgs{})]struct{}
)
```

## 5. Failures

Return an `error` last. Wrap with `%w`, and test with `errors.Is` and `errors.As`. Offer a struct error with the raw OS code. Do not panic in the library. Return partial progress beside the error, as `io.Reader` does.

## 6. Control flow

Handle the error first and keep the main path unindented. Put `defer` right after a successful open. Do not defer inside a loop.

## 7. Arithmetic

Integers wrap silently and conversions truncate silently. Use `bits.Add64` and `bits.Mul64`, and compare with the limit before a conversion. `gosec` reports some unsafe conversions.

## 8. Allocation and ownership

Allocation failure ends the program, so bound every external size first. `append` can write into a shared array: use `slices.Clip` before handing out a slice. State who may change a slice after the call.

## 9. Data layout and dispatch

Use arrays indexed by a constant for tables. Order struct fields by the C header, not by size.

## 10. Concurrency

Give the engine one goroutine that calls `runtime.LockOSThread`. Pass requests and results through channels. Take `context.Context` as the first parameter: when it ends, request an engine cancel and wait for the terminal completion. Each goroutine has an owner that waits for it.

## 11. Wire formats

Use `encoding/binary` with an explicit byte order. Check `len` first. Do not cast a byte slice to a struct.

## 12. Unsafe boundaries

`cgo` and `unsafe` stay in `internal/ffi`, and `depguard` enforces it. C must not keep a Go pointer after the call. Use C memory for buffers in flight. Pass callbacks as `cgo.Handle`. Recover from every panic in an exported callback.

## 13. Dependencies

Ship none. Run `govulncheck` and `go mod verify` in CI.

## 14. Public APIs

Accept interfaces and return structs. Keep internals under `internal/`. Adding a method to a public interface breaks its implementers.

## 15. Verification

Run `go test -race`. Run once more with `GOEXPERIMENT=cgocheck2`. Fuzz decoders. Test time-dependent code with `testing/synctest`.

## 16. Numerical contracts

Use `time.Duration` for time.

## 17. Numerical libraries

None is needed.

## 18. Traits

Pin an interface with `var _ io.Closer = (*Engine)(nil)`. Give owners a field whose type has empty `Lock` and `Unlock` methods, so that `go vet` reports a copy.

## Older versions

The example runs unchanged on 1.26. Generic methods need 1.27: do not publish them while 1.26 is supported.
