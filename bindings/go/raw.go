package charon

import (
	"context"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// RawArgument is the argument of a command. The zero value is none.
type RawArgument struct {
	native ffi.Argument
}

// IntegerArgument is a number.
func IntegerArgument(value int32) RawArgument {
	return RawArgument{ffi.Argument{Kind: ffi.ArgumentInteger, Value: value}}
}

// ReadArgument is the address of a copy of data, which the command reads.
func ReadArgument(data []byte) RawArgument {
	return RawArgument{ffi.Argument{Kind: ffi.ArgumentRead, Data: data}}
}

// WriteArgument is the address of size zero bytes, which the command writes.
func WriteArgument(size int) RawArgument {
	return RawArgument{ffi.Argument{Kind: ffi.ArgumentWrite, Data: make([]byte, size)}}
}

// ReadWriteArgument is the address of a copy of data, which the command reads and writes.
func ReadWriteArgument(data []byte) RawArgument {
	return RawArgument{ffi.Argument{Kind: ffi.ArgumentReadWrite, Data: data}}
}

func (f *File) raw(ctx context.Context, submit submission) (int32, []byte, error) {
	done, err := f.engine.run(ctx, submit)
	return int32(done.Transferred), done.Data, err // #nosec G115 -- the bits of an int32.
}

// Fcntl runs an fcntl(2) command that charon knows, and returns its result. The value is nil for a
// command without a number. A command that may wait needs QuirkRawControlMayBlock. Windows has none.
func (f *File) Fcntl(ctx context.Context, command int32, value *int32) (int32, error) {
	result, _, err := f.raw(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Fcntl(f.number, command, value, tag)
	})
	return result, err
}

// UnsafeFcntl runs any fcntl(2) command, and returns its result and its memory afterwards.
//
// The caller vouches that the command uses only that memory, keeps no pointer, and changes nothing
// that the engine relies on: O_NONBLOCK, close-on-exec, duplicates of the descriptor, and signals to
// the process. One that charon does not know needs a library built with charon_hazmat, and
// QuirkRawControlMayBlock.
func (f *File) UnsafeFcntl(
	ctx context.Context, command int32, argument RawArgument,
) (int32, []byte, error) {
	return f.raw(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.UnsafeFcntl(f.number, command, argument.native, tag)
	})
}

// UnsafeIoctl runs an ioctl(2) request, or a control code of Windows, and returns its result and its
// memory afterwards. The caller vouches for it as for UnsafeFcntl. It needs a library built with
// charon_hazmat, and QuirkRawControlMayBlock.
func (f *File) UnsafeIoctl(
	ctx context.Context, request uint64, argument RawArgument,
) (int32, []byte, error) {
	return f.raw(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.UnsafeIoctl(f.number, request, argument.native, tag)
	})
}

// UnsafeUringCommand gives a command of io_uring to the driver of the file, and returns its result
// and the data afterwards. The payload has 16 or 80 bytes, and the driver gets a copy of data. The
// caller vouches for it as for UnsafeFcntl. It needs a library built with charon_hazmat.
func (f *File) UnsafeUringCommand(
	ctx context.Context, command uint32, payload, data []byte,
) (int32, []byte, error) {
	return f.raw(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.UnsafeUringCommand(f.number, command, payload, data, tag)
	})
}
