package charon_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	charon "github.com/h3xc4t/charon/bindings/go"
)

const readWrite = charon.ForReading | charon.ForWriting

func TestPathsStartAtAnOpenDirectory(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, charon.Config{})
	base := t.TempDir()
	want(t, engine.CreateDirectory(ctx, charon.Path{Name: filepath.Join(base, "d")}), nil)
	directory, err := engine.OpenAt(ctx, charon.Path{Name: base}, charon.ForReading)
	want(t, err, nil)
	file, err := engine.OpenAt(ctx, directory.At("a"), readWrite|charon.Create|charon.Exclusive)
	want(t, err, nil)
	_, err = engine.OpenAt(ctx, directory.At("a"), readWrite|charon.Create|charon.Exclusive)
	want(t, err, charon.AlreadyExists)
	want(t, engine.CreateDirectory(ctx, file.At("b")), charon.NotADirectory)

	want(t, file.Truncate(ctx, 12), nil)
	want(t, file.Truncate(ctx, -1), charon.InvalidInput)
	want(t, file.SyncData(ctx), nil)
	want(t, file.Sync(ctx), nil)
	found, err := engine.Stat(ctx, directory.At("a"), charon.Follow)
	want(t, err, nil)
	if found.Size == nil || *found.Size != 12 || *found.Kind != charon.RegularFile {
		t.Fatal(found)
	}
	want(t, file.CloseContext(ctx), nil)
	want(t, file.CloseContext(ctx), charon.BadDescriptor)

	want(t, engine.Rename(ctx, directory.At("a"), directory.At("b")), nil)
	want(t, engine.Link(ctx, directory.At("b"), directory.At("c"), charon.Follow), nil)
	if runtime.GOOS != "windows" {
		want(t, engine.Symlink(ctx, "b", directory.At("s")), nil)
		found, err = engine.Stat(ctx, directory.At("s"), charon.NoFollow)
		want(t, err, nil)
		if *found.Kind != charon.Symlink {
			t.Fatal(*found.Kind)
		}
		want(t, engine.RemoveFile(ctx, directory.At("s")), nil)
	}
	want(t, engine.RemoveFile(ctx, directory.At("b")), nil)
	want(t, engine.RemoveFile(ctx, directory.At("c")), nil)
	want(t, engine.RemoveDirectory(ctx, directory.At("d")), nil)
	_, err = engine.Stat(ctx, directory.At("b"), charon.Follow)
	want(t, err, charon.NotFound)
	left, err := os.ReadDir(base)
	want(t, err, nil)
	if len(left) != 0 {
		t.Fatal(left)
	}
}

func TestLocksAttributesAndSpace(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, charon.Config{})
	path := filepath.Join(t.TempDir(), "file")
	one, err := engine.OpenAt(ctx, charon.Path{Name: path}, readWrite|charon.Create)
	want(t, err, nil)
	two, err := engine.OpenAt(ctx, charon.Path{Name: path}, readWrite)
	want(t, err, nil)
	want(t, one.Lock(ctx, 0, 0, charon.NoWait), nil)
	want(t, two.Lock(ctx, 0, 0, charon.Shared|charon.NoWait), charon.WouldBlock)
	want(t, one.Unlock(ctx, 0, 0), nil)
	want(t, two.Lock(ctx, 0, 0, charon.Shared|charon.NoWait), nil)

	// Not every system and file system has these.
	optional := func(err error) bool {
		t.Helper()
		if err != nil {
			want(t, err, charon.Unsupported)
		}
		return err == nil
	}
	optional(one.SyncRange(ctx, 0, 0, charon.StartWrite))
	optional(one.Advise(ctx, 0, 0, charon.RandomUse))
	optional(one.Allocate(ctx, 0, 4096, charon.ReserveKeepSize))
	if optional(one.SetAttribute(ctx, "user.charon", []byte("abc"), charon.SetAttribute)) {
		value, err := engine.Attribute(ctx, path, "user.charon", 16)
		want(t, err, nil)
		if string(value) != "abc" {
			t.Fatal(value)
		}
		err = engine.SetAttribute(ctx, path, "user.charon", nil, charon.CreateAttribute)
		want(t, err, charon.AlreadyExists)
		value, err = one.Attribute(ctx, "user.charon", 16)
		want(t, err, nil)
		if string(value) != "abc" {
			t.Fatal(value)
		}
	}
}
