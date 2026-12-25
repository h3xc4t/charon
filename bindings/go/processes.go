package charon

import (
	"context"
	"math"
	"strings"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// Signal is a signal for a child process. Windows, illumos and Solaris have only SignalKill.
type Signal uint32

// The signals. SignalKill ends a process at once.
const (
	SignalKill Signal = iota + 1
	SignalHangup
	SignalInterrupt
	SignalQuit
	SignalTerminate
	SignalUser1
	SignalUser2
	SignalPipe
	SignalAlarm
	SignalVirtualAlarm
	SignalProfile
	SignalChild
	SignalContinue
	SignalTerminalStop
	SignalTerminalInput
	SignalTerminalOutput
	SignalWindowChange
	SignalUrgent
	SignalIO
	SignalCPULimit
)

// Command is a program to start. The child gets only what is named here, unlike with os/exec.
type Command struct {
	// Program is a path, which is not looked up in PATH.
	Program string
	// Arguments come after the name of the program itself.
	Arguments []string
	// Environment has the variables as NAME=value. A later one replaces an earlier one.
	Environment []string
	// InheritEnvironment gives the child the variables of this process too.
	InheritEnvironment bool
	// Directory is where the child starts. Program must then not be relative. Empty means the
	// directory of this process.
	Directory string
	// Stdin, Stdout and Stderr are the null device if they are nil. The last two may be one file.
	// The engine closes them here once the operation has started. Engine.Pipe makes them.
	Stdin, Stdout, Stderr *File
}

// Child is a child process. Call Wait or Release once for each, or it stays a zombie on Unix.
type Child struct {
	engine *Engine
	number uint64
	// PID is its number in the system.
	PID int
}

// Exit is how a child process ended.
type Exit struct {
	// Code is the exit code, or 0 if a signal ended the child.
	Code uint32
	// Signal is the system's number of the signal that ended the child, or 0.
	Signal int
}

// block has each text with a zero byte after it.
func block(texts []string) ([]byte, error) {
	var all []byte
	for _, text := range texts {
		if strings.IndexByte(text, 0) >= 0 {
			return nil, &Error{Kind: InvalidInput}
		}
		all = append(append(all, text...), 0)
	}
	return all, nil
}

// Spawn starts a program. Closing the engine does not end the child. If the context ends once the
// program runs, the call still returns the child.
func (e *Engine) Spawn(ctx context.Context, command Command) (*Child, error) {
	arguments, err := block(command.Arguments)
	if err != nil {
		return nil, err
	}
	environment, err := block(command.Environment)
	if err != nil {
		return nil, err
	}
	number := func(file *File) uint64 {
		if file == nil {
			return 0
		}
		return file.number
	}
	raw := ffi.Command{
		Program:     []byte(command.Program),
		Arguments:   arguments,
		Environment: environment,
		Directory:   []byte(command.Directory),
		Input:       number(command.Stdin),
		Output:      number(command.Stdout),
		Error:       number(command.Stderr),
		Inherit:     command.InheritEnvironment,
	}
	done, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Spawn(raw, tag)
	})
	if err != nil {
		return nil, err
	}
	return &Child{engine: e, number: done.Value, PID: small(done.Second)}, nil
}

// small converts a number of the system, which has 32 bits.
func small(number uint64) int { return int(min(number, math.MaxUint32)) }

func (c *Child) wait(ctx context.Context, observe bool) (Exit, error) {
	done, err := c.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.WaitChild(c.number, observe, tag)
	})
	if err != nil {
		return Exit{}, err
	}
	return Exit{Code: uint32(min(done.Value, math.MaxUint32)), Signal: small(done.Second)}, nil
}

// Wait returns once the child has ended. While it runs, every other use of the child gives Busy. To
// end the child after some time, let the context end first.
func (c *Child) Wait(ctx context.Context) (Exit, error) { return c.wait(ctx, false) }

// Observe is like Wait, but the child must still be waited for.
func (c *Child) Observe(ctx context.Context) (Exit, error) { return c.wait(ctx, true) }

// Signal sends a signal. The child must still be waited for.
func (c *Child) Signal(signal Signal) error {
	return c.engine.use(func(native ffi.Engine) ffi.Status {
		return native.SignalChild(c.number, uint32(signal))
	})
}

// Kill ends the child at once. It must still be waited for.
func (c *Child) Kill() error { return c.Signal(SignalKill) }

// Release forgets the child, which runs on.
func (c *Child) Release() error {
	return c.engine.use(func(native ffi.Engine) ffi.Status { return native.ReleaseChild(c.number) })
}
