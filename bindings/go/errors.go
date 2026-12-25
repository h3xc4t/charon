package charon

import (
	"fmt"
	"syscall"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// Kind classifies a failure, alike on every system. It is an error, so errors.Is finds it in an
// *Error: errors.Is(err, charon.NotFound).
type Kind uint32

// The kinds of failure.
const (
	// Canceled: the operation was canceled, or the engine is shutting down.
	Canceled Kind = 1
	// TimedOut: the time limit passed.
	TimedOut Kind = 2
	// WouldBlock: it would have to wait.
	WouldBlock Kind = 3
	// Interrupted: a signal interrupted the call.
	Interrupted Kind = 4
	// NotFound: there is no such file or operation.
	NotFound Kind = 5
	// PermissionDenied: the system does not allow it.
	PermissionDenied Kind = 6
	// BadDescriptor: the file is closed, or not open for this.
	BadDescriptor Kind = 7
	// InvalidInput: an argument is wrong.
	InvalidInput Kind = 8
	// Busy: the engine is full, or the file is in use.
	Busy Kind = 9
	// Unsupported: this system or engine cannot do it.
	Unsupported Kind = 10
	// BrokenPipe: the reader is gone.
	BrokenPipe Kind = 11
	// ConnectionRefused: the peer refused the connection.
	ConnectionRefused Kind = 12
	// ConnectionReset: the peer reset the connection.
	ConnectionReset Kind = 13
	// ConnectionAborted: the connection was aborted.
	ConnectionAborted Kind = 14
	// NotConnected: the socket is not connected.
	NotConnected Kind = 15
	// AddressInUse: the address is in use.
	AddressInUse Kind = 16
	// AddressNotAvailable: the address is not of this machine.
	AddressNotAvailable Kind = 17
	// AlreadyExists: the file exists.
	AlreadyExists Kind = 18
	// NotADirectory: a part of the path is not a directory.
	NotADirectory Kind = 19
	// IsADirectory: it is a directory.
	IsADirectory Kind = 20
	// DirectoryNotEmpty: the directory is not empty.
	DirectoryNotEmpty Kind = 21
	// CrossesDevices: the paths are on two file systems.
	CrossesDevices Kind = 22
	// TryAgain: the system is short of something for now.
	TryAgain Kind = 23
	// OutOfMemory: there is no memory.
	OutOfMemory Kind = 24
	// LimitReached: a limit of the system is reached.
	LimitReached Kind = 25
	// BadAddress: a pointer is wrong.
	BadAddress Kind = 26
	// InvalidData: the data is malformed.
	InvalidData Kind = 27
	// FenceFailed: a step before it in a graph failed.
	FenceFailed Kind = 28
	// Other: anything else. The code of the operating system may tell more.
	Other Kind = 29
	// Closed: the engine is shut down, and every completion was taken.
	Closed Kind = 1000
	// Panic: the library failed inside. Release the engine.
	Panic Kind = 1001
)

func (k Kind) Error() string { return ffi.ErrorName(uint32(k)) }

// Effect is what an operation did although it did not complete.
type Effect uint32

// The effects.
const (
	// NoEffect: it changed nothing.
	NoEffect Effect = iota
	// Partial: some bytes moved first.
	Partial
	// PartialLoss: some bytes moved first, and others are gone.
	PartialLoss
	// Committed: it took full effect although it was canceled.
	Committed
	// Uncertain: what it did is unknown.
	Uncertain
)

// Error is a failure. errors.Is finds its Kind, and the system's own error, such as
// fs.ErrNotExist.
type Error struct {
	Kind Kind
	// OSCode is the code of the system, or 0.
	OSCode int32
	Effect Effect
	// Transferred bytes moved before the failure, and Lost bytes are gone.
	Transferred uint32
	Lost        uint32
}

func (e *Error) Error() string {
	switch {
	case e.OSCode == 0:
		return "charon: " + e.Kind.Error()
	case e.OSCode < 0:
		return fmt.Sprintf("charon: %v: system code %d", e.Kind, e.OSCode)
	default:
		return fmt.Sprintf("charon: %v: %v", e.Kind, syscall.Errno(e.OSCode))
	}
}

// Unwrap returns the kind and the system's error. A negative code is not an errno.
func (e *Error) Unwrap() []error {
	if e.OSCode <= 0 {
		return []error{e.Kind}
	}
	return []error{e.Kind, syscall.Errno(e.OSCode)}
}

func failure(status ffi.Status) error {
	if status.Kind == 0 {
		return nil
	}
	return &Error{Kind: Kind(status.Kind), OSCode: status.OSCode}
}
