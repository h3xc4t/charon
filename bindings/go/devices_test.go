package charon_test

import (
	"errors"
	"path/filepath"
	"runtime"
	"testing"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func open(t *testing.T, engine *charon.Engine) *charon.File {
	t.Helper()
	mode := charon.ForReading | charon.ForWriting | charon.Create
	file, err := engine.Open(filepath.Join(t.TempDir(), "file"), mode)
	want(t, err, nil)
	t.Cleanup(func() { want(t, file.Close(), nil) })
	return file
}

func TestAChangeEndsAWatch(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	file := open(t, engine)
	watches, err := engine.Supports("WatchVnode")
	want(t, err, nil)
	if !watches {
		_, err = file.Watch(t.Context(), charon.ChangeWrite)
		want(t, err, charon.Unsupported)
		return
	}
	type result struct {
		seen charon.Changes
		err  error
	}
	ended := make(chan result, 1)
	go func() {
		seen, failure := file.Watch(t.Context(), charon.ChangeWrite|charon.ChangeDelete)
		ended <- result{seen, failure}
	}()
	// The watch may start after some of the writes.
	for {
		_, err = file.WriteAt(t.Context(), []byte("new"), 0)
		want(t, err, nil)
		select {
		case got := <-ended:
			want(t, got.err, nil)
			same(t, got.seen, charon.ChangeWrite)
			return
		default:
		}
	}
}

func TestAFileIsNoDevice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	file := open(t, start(t, charon.Config{}))
	_, line := file.WaitSerial(ctx, charon.LineCTS)
	_, functions := file.I2CFunctions(ctx)
	_, transfer := file.TransferSMBus(ctx, charon.ReadByte, 1, 0)
	for _, err := range []error{
		file.ConfigureSerial(ctx, charon.SerialSettings{Baud: 9600}),
		file.DiscardSerial(ctx, charon.UnreadBytes|charon.UnsentBytes),
		file.SetExclusive(ctx, true),
		file.DrainSerial(ctx),
		line,
		file.WaitFence(ctx),
		functions,
		file.SelectI2C(ctx, 8),
		transfer,
	} {
		var failure *charon.Error
		if !errors.As(err, &failure) {
			t.Error("no error of the engine: ", err)
		}
	}
	want(t, file.ConfigureSerial(ctx, charon.SerialSettings{Baud: 9600, DataBits: 4}), charon.InvalidInput)
	want(t, file.SelectI2C(ctx, 128), charon.InvalidInput)
	_, err := file.TransferSMBus(ctx, charon.SendByte, 0, 256)
	want(t, err, charon.InvalidInput)
}

func TestATerminalIsConfigured(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("other systems refuse the controlling end")
	}
	ctx := t.Context()
	engine := start(t, charon.Config{Quirks: charon.QuirkPoolMayWait})
	file, err := engine.Open("/dev/ptmx", charon.ForReading|charon.ForWriting)
	want(t, err, nil)
	settings := charon.SerialSettings{Baud: 19200, StopBits: 2, Flow: charon.SoftwareFlowControl}
	want(t, file.ConfigureSerial(ctx, settings), nil)
	want(t, file.DiscardSerial(ctx, charon.UnreadBytes|charon.UnsentBytes), nil)
	want(t, file.SetExclusive(ctx, true), nil)
	want(t, file.SetExclusive(ctx, false), nil)
	want(t, file.DrainSerial(ctx), nil)
	want(t, file.Close(), nil)
}
