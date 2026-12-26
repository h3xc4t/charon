package charon_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func start(t *testing.T, config charon.Config) *charon.Engine {
	t.Helper()
	engine, err := charon.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Error(err)
		}
	})
	return engine
}

func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

func TestFiles(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, charon.Config{})
	path := filepath.Join(t.TempDir(), "file")
	file, err := engine.Open(path, charon.ForReading|charon.ForWriting|charon.Create)
	want(t, err, nil)
	n, err := file.WriteAt(ctx, []byte("carried across"), 0)
	want(t, err, nil)
	if n != 14 {
		t.Fatal(n)
	}
	buffer := make([]byte, 100)
	n, err = file.ReadAt(ctx, buffer, 8)
	want(t, err, nil)
	if string(buffer[:n]) != "across" {
		t.Fatal(n)
	}
	_, err = file.ReadAt(ctx, buffer, 1000)
	want(t, err, io.EOF)
	_, err = file.ReadAt(ctx, nil, 0)
	want(t, err, nil)
	_, err = file.ReadAt(ctx, buffer, -1)
	want(t, err, charon.InvalidInput)
	want(t, file.Close(), nil)
	want(t, file.Close(), charon.BadDescriptor)
	want(t, os.Remove(path), nil)
	_, err = engine.Open(path, charon.ForReading)
	want(t, err, charon.NotFound)
	want(t, err, fs.ErrNotExist)
}

func TestContext(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	err := engine.Sleep(ctx, time.Hour)
	want(t, err, context.DeadlineExceeded)
	want(t, err, charon.Canceled)
	// It does not start with a context that has ended.
	err = engine.Sleep(ctx, 0)
	want(t, err, context.DeadlineExceeded)
	if errors.Is(err, charon.Canceled) {
		t.Fatal("it started")
	}
}

func TestCancelRacesWithTheEnd(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{Capacity: 1})
	for turn := range 200 {
		ctx, cancel := context.WithCancel(t.Context())
		go cancel()
		err := engine.Sleep(ctx, time.Duration(turn)*time.Microsecond)
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		cancel()
		// Its place is free again.
		want(t, engine.Sleep(t.Context(), 0), nil)
	}
}

func TestCloseEndsWhatRuns(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{Capacity: 1})
	ended := make(chan error)
	go func() {
		for {
			// The short sleeps below may fill the engine first.
			if err := engine.Sleep(context.Background(), time.Hour); !errors.Is(err, charon.Busy) {
				ended <- err
				return
			}
		}
	}()
	for {
		// The engine is full once that timer runs.
		if err := engine.Sleep(t.Context(), 0); errors.Is(err, charon.Busy) {
			break
		}
	}
	var closing sync.WaitGroup
	for range 4 {
		closing.Go(func() {
			if err := engine.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	want(t, <-ended, charon.Canceled)
	closing.Wait()
	want(t, engine.Sleep(t.Context(), 0), charon.Closed)
	_, err := engine.Supports("Read")
	want(t, err, charon.Closed)
}

func TestManyGoroutines(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	var group sync.WaitGroup
	for worker := range 32 {
		group.Go(func() {
			for turn := range 100 {
				ctx, cancel := context.WithCancel(t.Context())
				if (worker+turn)%3 == 0 {
					go cancel()
				}
				err := engine.Sleep(ctx, 50*time.Microsecond)
				if err != nil && !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
				cancel()
			}
		})
	}
	group.Wait()
}

func TestSupports(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	if yes, err := engine.Supports("Read"); !yes || err != nil {
		t.Fatal(yes, err)
	}
	_, err := engine.Supports("read")
	want(t, err, charon.NotFound)
	_, err = engine.Supports("")
	want(t, err, charon.NotFound)
}

func TestEveryKindOfTheHeader(t *testing.T) {
	t.Parallel()
	header, err := os.ReadFile("../c/include/charon.h")
	want(t, err, nil)
	source, err := os.ReadFile("errors.go")
	want(t, err, nil)
	for _, row := range regexp.MustCompile(`#define CHARON_ERROR_\w+ (\d+)`).FindAllSubmatch(header, -1) {
		if number := string(row[1]); number != "0" && !strings.Contains(string(source), " Kind = "+number+"\n") {
			t.Errorf("errors.go lacks kind %s", number)
		}
	}
}

func TestErrorText(t *testing.T) {
	t.Parallel()
	negative := &charon.Error{Kind: charon.Other, OSCode: -5}
	if text := negative.Error(); !strings.HasSuffix(text, "system code -5") {
		t.Fatal(text)
	}
	if len(negative.Unwrap()) != 1 {
		t.Fatal("a negative code became an errno")
	}
}

func TestSettings(t *testing.T) {
	engine, err := charon.New(charon.Config{
		Quirks:         charon.QuirkDNSMayBlock | charon.QuirkPoolMayWait,
		Backends:       charon.BackendLinuxEpoll | charon.BackendDarwinKqueue | charon.BackendBsdKqueue | charon.BackendWinIocp,
		RingEntries:    8,
		ElasticWorkers: 2,
		ElasticIdle:    time.Microsecond,
		ReleaseGrace:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { want(t, engine.Close(), nil) }()
	// Only the workers and io_uring can open a file.
	if _, err := engine.OpenAt(t.Context(), charon.Path{Name: "."}, charon.ForReading); !errors.Is(err, charon.Unsupported) {
		t.Fatal(err)
	}
	for _, config := range []charon.Config{{ElasticIdle: -1}, {Quirks: 1 << 31}} {
		if _, err := charon.New(config); err == nil {
			t.Fatal("accepted", config)
		}
	}
}

func same[T comparable](t *testing.T, got, expected T) {
	t.Helper()
	if got != expected {
		t.Fatalf("got %v, not %v", got, expected)
	}
}

func TestVectored(t *testing.T) {
	engine, err := charon.New(charon.Config{})
	want(t, err, nil)
	defer func() { want(t, engine.Close(), nil) }()
	ctx := t.Context()
	mode := charon.ForReading | charon.ForWriting | charon.Create
	path := charon.Path{Name: filepath.Join(t.TempDir(), "file")}
	file, err := engine.OpenAt(ctx, path, mode)
	want(t, err, nil)

	n, err := file.WriteVectored(ctx, [][]byte{[]byte("one"), []byte("two")}, 0)
	want(t, err, nil)
	same(t, n, 6)
	parts := [][]byte{make([]byte, 4), make([]byte, 9), make([]byte, 1)}
	n, err = file.ReadVectored(ctx, parts, 0)
	want(t, err, nil)
	same(t, n, 6)
	same(t, string(parts[0]), "onet")
	same(t, string(parts[1][:2]), "wo")
	_, err = file.ReadVectored(ctx, parts, 6)
	want(t, err, io.EOF)
	_, err = file.ReadVectored(ctx, make([][]byte, charon.MaxParts+1), 0)
	want(t, err, charon.InvalidInput)
	_, err = file.WriteVectored(ctx, nil, 0)
	want(t, err, charon.InvalidInput)
	_, err = file.WriteVectored(ctx, parts, -2)
	want(t, err, charon.InvalidInput)

	alignment, err := file.DirectAlignment()
	want(t, err, nil)
	same(t, alignment, charon.Alignment{})
	copies, err := engine.Supports("CopyFileRange")
	want(t, err, nil)
	n, err = file.CopyRange(ctx, 10, file, 0, 3)
	if copies {
		want(t, err, nil)
		same(t, n, 3)
	} else {
		want(t, err, charon.Unsupported)
	}
	n, err = file.Transfer(ctx, 10, file, 0, 3)
	want(t, err, nil)
	same(t, n, 3)
	want(t, file.Close(), nil)
	_, err = file.DirectAlignment()
	want(t, err, charon.BadDescriptor)
}
