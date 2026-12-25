package charon_test

import (
	"io"
	"path/filepath"
	"testing"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func TestGranules(t *testing.T) {
	t.Parallel()
	const size = 65536
	ctx := t.Context()
	engine := start(t, charon.Config{Quirks: charon.QuirkLazyCommit |
		charon.QuirkDecommitMayLoseGranules | charon.QuirkMapMayLoseGranules})
	_, err := engine.Reserve(3, 1)
	want(t, err, charon.InvalidInput)
	memory, err := engine.Reserve(size, 2)
	want(t, err, nil)
	want(t, memory.Write(ctx, 0, []byte("nothing there")), charon.InvalidInput)
	want(t, memory.Commit(ctx, 0, 2), nil)
	want(t, memory.Write(ctx, 0, []byte("memory")), nil)
	want(t, memory.Advise(ctx, 0, charon.MemoryWillNeed), nil)

	file, err := engine.Open(filepath.Join(t.TempDir(), "file"),
		charon.ForReading|charon.ForWriting|charon.Create)
	want(t, err, nil)
	n, err := memory.WriteFile(ctx, 0, 6, file, 0)
	if n != 6 || err != nil {
		t.Fatal(n, err)
	}
	n, err = memory.ReadFile(ctx, 1, file, 0)
	if n != 6 || err != nil {
		t.Fatal(n, err)
	}
	_, err = memory.ReadFile(ctx, 1, file, 6)
	want(t, err, io.EOF)
	buffer := make([]byte, 8)
	want(t, memory.Read(ctx, 1, buffer), nil)
	if string(buffer) != "memory\x00\x00" {
		t.Fatalf("%q", buffer)
	}

	want(t, file.Truncate(ctx, size), nil)
	mapped, err := engine.ReserveFiles(size, 1)
	want(t, err, nil)
	want(t, mapped.Map(ctx, file, 0, 0, 1), nil)
	want(t, mapped.Read(ctx, 0, buffer), charon.InvalidInput)
	_, err = mapped.WriteFile(ctx, 0, 6, file, size)
	want(t, err, nil)
	want(t, mapped.Unmap(ctx, 0, 1), nil)
	n, err = file.ReadAt(ctx, buffer, size)
	if string(buffer[:n]) != "memory" || err != nil {
		t.Fatalf("%q %v", buffer[:n], err)
	}
	want(t, file.Close(), nil)

	want(t, memory.Decommit(ctx, 0, 2), nil)
	want(t, memory.Read(ctx, 0, buffer), charon.InvalidInput)
}
