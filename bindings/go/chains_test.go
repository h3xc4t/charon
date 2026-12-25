package charon_test

import (
	"context"
	"errors"
	"testing"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func write(file *charon.File, data string) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := file.WriteAt(ctx, []byte(data), 0)
		return err //nolint:wrapcheck // The test looks at it.
	}
}

func content(t *testing.T, file *charon.File) string {
	t.Helper()
	data := make([]byte, 10)
	n, err := file.ReadAt(t.Context(), data, 0)
	if n == 0 {
		return ""
	}
	if n < len(data) && err != nil && !errors.Is(err, context.Canceled) {
		err = nil
	}
	want(t, err, nil)
	return string(data[:n])
}

func TestAChainRunsInOrder(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	file := open(t, engine)
	want(t, engine.Chain(t.Context(), write(file, "first"), write(file, "later"), file.Sync), nil)
	same(t, content(t, file), "later")
}

func TestAFailureEndsTheLaterSteps(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	file := open(t, engine)
	var later error
	err := engine.Chain(t.Context(), write(file, "kept"),
		func(ctx context.Context) error { return file.Truncate(ctx, -1) },
		write(file, "lost"))
	// A bad argument starts nothing, so the others do not start either.
	want(t, err, charon.InvalidInput)
	same(t, content(t, file), "")

	reader, writer, err := engine.Pipe(t.Context())
	want(t, err, nil)
	defer func() { want(t, errors.Join(reader.Close(), writer.Close()), nil) }()
	err = engine.Chain(t.Context(), write(file, "kept"),
		// A pipe has no size.
		func(ctx context.Context) error { return writer.Truncate(ctx, 1) },
		func(ctx context.Context) error {
			later = write(file, "lost")(ctx)
			return later
		})
	if err == nil || errors.Is(err, charon.Canceled) {
		t.Fatalf("got %v", err)
	}
	want(t, later, charon.Canceled)
	same(t, content(t, file), "kept")
}

func TestARefusedChainStartsNothing(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	file := open(t, engine)
	want(t, engine.Chain(t.Context()), charon.InvalidInput)
	want(t, engine.Chain(t.Context(), write(file, "no"), func(ctx context.Context) error {
		_, _, err := engine.Pipe(ctx)
		return err //nolint:wrapcheck // The test looks at it.
	}), charon.Unsupported)
	want(t, engine.Chain(t.Context(), write(file, "no"),
		func(context.Context) error { return nil }), charon.InvalidInput)
	same(t, content(t, file), "")
}

func TestTheContextEndsAChain(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	file := open(t, engine)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	want(t, engine.Chain(ctx, func(ctx context.Context) error {
		return engine.Sleep(ctx, time.Hour)
	}, write(file, "no")), context.DeadlineExceeded)
	same(t, content(t, file), "")
}

func TestADeadlineBoundsOneOperation(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	bounded, err := engine.Supports("LinkTimeout")
	want(t, err, nil)
	var ended error
	err = engine.Chain(t.Context(),
		func(ctx context.Context) error { return engine.Sleep(ctx, time.Hour) },
		func(ctx context.Context) error {
			ended = engine.Deadline(ctx, 5*time.Millisecond)
			return ended //nolint:wrapcheck // The test looks at it.
		})
	if !bounded {
		want(t, err, charon.Unsupported)
		return
	}
	want(t, err, charon.Canceled)
	want(t, ended, nil)
}
