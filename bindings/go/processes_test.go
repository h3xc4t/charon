package charon_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

const role = "CHARON_ROLE"

// TestMain lets this program be the child of its tests.
func TestMain(m *testing.M) {
	if os.Getenv(role) == "" {
		os.Exit(m.Run())
	}
	input, err := io.ReadAll(os.Stdin)
	directory, _ := os.Getwd() //nolint:errcheck // The test compares it.
	_, _ = fmt.Printf("%q %s %s %v", os.Args[1:], directory, input, err)
	os.Exit(7)
}

func child(t *testing.T, stdin, output *charon.File, arguments ...string) charon.Command {
	t.Helper()
	program, err := os.Executable()
	want(t, err, nil)
	return charon.Command{
		Program: program, Arguments: arguments, Environment: []string{role + "=", role + "=a=b"},
		InheritEnvironment: true, Directory: filepath.Dir(program),
		Stdin: stdin, Stdout: output, Stderr: output,
	}
}

// Windows reads and writes a pipe only with this quirk.
var processes = charon.Config{Quirks: charon.QuirkPoolMayWait}

func TestChildGetsItsCommand(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, processes)
	input, toChild, err := engine.Pipe(ctx)
	want(t, err, nil)
	fromChild, output, err := engine.Pipe(ctx)
	want(t, err, nil)
	command := child(t, input, output, "", "two words", "é")
	started, err := engine.Spawn(ctx, command)
	want(t, err, nil)
	if started.PID == 0 || started.PID == os.Getpid() {
		t.Fatal(started.PID)
	}
	want(t, input.Close(), charon.BadDescriptor)
	_, err = toChild.Write(ctx, []byte("hello"))
	want(t, err, nil)
	want(t, toChild.Close(), nil)
	var report []byte
	for buffer := make([]byte, 4096); ; {
		size, failure := fromChild.Read(ctx, buffer)
		if errors.Is(failure, io.EOF) {
			break
		}
		want(t, failure, nil)
		report = append(report, buffer[:size]...)
	}
	directory, err := filepath.EvalSymlinks(command.Directory)
	want(t, err, nil)
	same(t, string(report), fmt.Sprintf("%q %s hello <nil>", command.Arguments, directory))
	for _, wait := range []func(context.Context) (charon.Exit, error){started.Observe, started.Wait} {
		exit, err := wait(ctx)
		want(t, err, nil)
		same(t, exit, charon.Exit{Code: 7})
	}
	want(t, started.Kill(), charon.BadDescriptor)
}

func TestChildCanBeEndedAfterSomeTime(t *testing.T) {
	t.Parallel()
	engine := start(t, processes)
	input, _, err := engine.Pipe(t.Context())
	want(t, err, nil)
	started, err := engine.Spawn(t.Context(), child(t, input, nil))
	want(t, err, nil)
	limited, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err = started.Wait(limited)
	want(t, err, context.DeadlineExceeded)
	want(t, started.Kill(), nil)
	exit, err := started.Wait(t.Context())
	want(t, err, nil)
	if runtime.GOOS == "windows" {
		same(t, exit, charon.Exit{Code: 1})
	} else {
		same(t, exit, charon.Exit{Signal: 9})
	}
}

func TestChildRefusals(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, processes)
	missing := filepath.Join(t.TempDir(), "missing")
	_, err := engine.Spawn(ctx, charon.Command{Program: missing})
	want(t, err, charon.NotFound)
	for _, command := range []charon.Command{
		{Program: missing, Arguments: []string{"\x00"}},
		{Program: missing, Environment: []string{"\x00"}},
		{Program: missing, Environment: []string{"no value"}},
	} {
		_, err = engine.Spawn(ctx, command)
		want(t, err, charon.InvalidInput)
	}
	input, _, err := engine.Pipe(ctx)
	want(t, err, nil)
	started, err := engine.Spawn(ctx, child(t, input, nil))
	want(t, err, nil)
	want(t, started.Signal(0), charon.InvalidInput)
	if runtime.GOOS == "windows" {
		want(t, started.Signal(charon.SignalTerminate), charon.Unsupported)
	} else {
		want(t, started.Signal(charon.SignalTerminate), nil)
	}
	want(t, started.Release(), nil)
	want(t, started.Release(), charon.BadDescriptor)
}
