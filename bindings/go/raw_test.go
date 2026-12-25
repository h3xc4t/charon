package charon_test

import (
	"errors"
	"runtime"
	"testing"

	charon "github.com/h3xc4t/charon/bindings/go"
)

// The library is built without charon_hazmat.
func TestCommandsByNumber(t *testing.T) {
	t.Parallel()
	const getFlags = 3
	ctx := t.Context()
	file := open(t, start(t, charon.Config{}))
	flags, err := file.Fcntl(ctx, getFlags, nil)
	again, data, vouched := file.UnsafeFcntl(ctx, getFlags, charon.RawArgument{})
	if runtime.GOOS == "windows" {
		want(t, err, charon.Unsupported)
		want(t, vouched, charon.Unsupported)
	} else {
		want(t, err, nil)
		want(t, vouched, nil)
		same(t, flags&3, 2)
		same(t, again, flags)
		same(t, len(data), 0)
		number := int32(1)
		_, err = file.Fcntl(ctx, getFlags, &number)
		want(t, err, charon.InvalidInput)
	}
	// F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
	locks := map[string]struct {
		command int32
		kind    int
		shared  byte
	}{"linux": {5, 0, 0}, "darwin": {7, 20, 1}}
	if lock, known := locks[runtime.GOOS]; known {
		memory := make([]byte, 32)
		memory[lock.kind] = lock.shared
		_, data, err = file.UnsafeFcntl(ctx, lock.command, charon.ReadWriteArgument(memory))
		want(t, err, nil)
		same(t, len(data), len(memory))
		same(t, data[lock.kind], 2)
	}
	for _, argument := range []charon.RawArgument{
		{},
		charon.IntegerArgument(1),
		charon.ReadArgument([]byte("new")),
		charon.WriteArgument(4),
		charon.ReadWriteArgument([]byte("new")),
	} {
		_, _, err = file.UnsafeIoctl(ctx, 0, argument)
		if !errors.Is(err, charon.Unsupported) {
			t.Error(argument, err)
		}
	}
	_, _, err = file.UnsafeUringCommand(ctx, 0, make([]byte, 16), []byte("new"))
	want(t, err, charon.Unsupported)
	_, _, err = file.UnsafeUringCommand(ctx, 0, make([]byte, 15), nil)
	want(t, err, charon.InvalidInput)
}
