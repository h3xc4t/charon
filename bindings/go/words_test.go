package charon_test

import (
	"runtime"
	"testing"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func TestAWakeEndsAWait(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, charon.Config{Quirks: charon.QuirkPoolMayWait})
	word, err := charon.NewWord(7)
	want(t, err, nil)
	same(t, word.Add(1), uint32(7))
	same(t, word.Load(), uint32(8))
	want(t, engine.WaitWord(ctx, word, 7), charon.WouldBlock)
	ended := make(chan error, 1)
	go func() { ended <- engine.WaitWord(ctx, word, 8) }()
	// The wait begins at some time.
	for woken := uint32(0); woken == 0; {
		woken, err = engine.WakeWord(ctx, word, 5)
		want(t, err, nil)
	}
	want(t, <-ended, nil)
	word.Store(9)
	same(t, word.Load(), uint32(9))
}

func TestOtherSystemsHaveNoNamedPipes(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows has them")
	}
	engine := start(t, charon.Config{})
	_, err := engine.PipeServer(`\\.\pipe\charon-go`, charon.ForReading)
	want(t, err, charon.Unsupported)
	want(t, open(t, engine).ConnectPipe(t.Context()), charon.Unsupported)
}
