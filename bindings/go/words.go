package charon

import (
	"context"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// Word is a number that operations wait on. It belongs to no engine: any goroutine may use it, and
// the operations of several engines may wait on it. NewWord makes it.
type Word struct {
	native *ffi.Word
}

// NewWord returns a word with this value. It fails only for lack of memory.
func NewWord(value uint32) (*Word, error) {
	native, made := ffi.NewWord(value)
	if err := failure(made); err != nil {
		return nil, err
	}
	return &Word{native}, nil
}

// Load returns the value. The caller sees all that another goroutine did before it stored that value.
func (w *Word) Load() uint32 { return w.native.Load() }

// Store changes the value. This wakes nobody: call Engine.WakeWord after it.
func (w *Word) Store(value uint32) { w.native.Store(value) }

// Add adds in one step, and returns what the value was before. After the largest number comes 0.
func (w *Word) Add(number uint32) uint32 { return w.native.Add(number) }

// WaitWord waits until WakeWord wakes it. Load the word again afterwards. The error is WouldBlock if
// the word is not expected, so a change just before is not missed.
//
// Without io_uring this needs QuirkPoolMayWait. Then each wait occupies a worker, the end of the
// context cannot end it once it runs, and Close waits until it is woken.
func (e *Engine) WaitWord(ctx context.Context, word *Word, expected uint32) error {
	_, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.WaitWord(word.native, expected, tag)
	})
	return err
}

// WakeWord wakes up to most waits for the word, the oldest first, and returns how many it woke.
func (e *Engine) WakeWord(ctx context.Context, word *Word, most uint32) (uint32, error) {
	done, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.WakeWord(word.native, most, tag)
	})
	return uint32(done.Value), err // #nosec G115 -- no more than most.
}

// PipeServer creates a server end of a named pipe, whose name starts with \\.\pipe\. The mode has
// ForReading, ForWriting or both, and Exclusive to fail if the pipe exists. Each server end serves
// one client at a time: File.ConnectPipe waits for one, and File.DisconnectPipe ends it. Clients of
// other computers are refused, but every user of this one can read. Windows only.
func (e *Engine) PipeServer(name string, mode Mode) (*File, error) {
	file := &File{engine: e}
	err := e.use(func(native ffi.Engine) (status ffi.Status) {
		file.number, status = native.PipeServer(name, uint32(mode))
		return status
	})
	if err != nil {
		return nil, err
	}
	return file, nil
}

// ConnectPipe waits until a client opens the pipe of this server end. Windows only.
func (f *File) ConnectPipe(ctx context.Context) error { return f.control(ctx, ffi.PipeConnect, 0) }

// DisconnectPipe disconnects the client of this server end. What it did not read is lost. Windows
// only.
func (f *File) DisconnectPipe(ctx context.Context) error {
	return f.control(ctx, ffi.PipeDisconnect, 0)
}
