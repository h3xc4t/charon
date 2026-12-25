// Package charon runs completion-based system calls. It is provisional.
//
// Each call blocks its goroutine, not a thread. If its context ends, the operation is canceled and
// the call returns once the operation has ended.
package charon

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

const (
	completed = 1
	canceled  = 2
)

// Config has the settings of an engine. The zero value takes the defaults.
type Config struct {
	// Capacity is the most operations that run at once, and the most open files. 0 means 256.
	Capacity uint32
	// Workers is the number of threads for calls that block. 0 means 4.
	Workers uint32
}

// Engine runs operations on a thread of its own. It is safe for concurrent use. Close it.
type Engine struct {
	// Held for reading during each call, so that Close releases an engine that nothing uses.
	life   sync.RWMutex
	native ffi.Engine
	closed bool

	mu      sync.Mutex
	pending map[uint64]chan ffi.Completion
	next    uint64
	// ended is set once no completion comes any more.
	ended bool
	done  chan struct{}
}

// New starts an engine.
func New(config Config) (*Engine, error) {
	if !ffi.Compatible() {
		return nil, &Error{Kind: Unsupported}
	}
	native, status := ffi.New(config.Capacity, config.Workers)
	if err := failure(status); err != nil {
		return nil, err
	}
	e := &Engine{
		native:  native,
		pending: make(map[uint64]chan ffi.Completion),
		done:    make(chan struct{}),
	}
	go e.deliver()
	return e, nil
}

// deliver passes completions on until the engine is shut down.
func (e *Engine) deliver() {
	defer close(e.done)
	for {
		completion, status := e.native.Wait(ffi.Forever)
		if status.Kind != 0 {
			break
		}
		e.take(completion.Tag) <- completion
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ended = true
	for _, waiting := range e.pending {
		close(waiting)
	}
	clear(e.pending)
}

func (e *Engine) take(tag uint64) chan ffi.Completion {
	e.mu.Lock()
	defer e.mu.Unlock()
	waiting := e.pending[tag]
	delete(e.pending, tag)
	return waiting
}

func (e *Engine) add() (uint64, chan ffi.Completion, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		return 0, nil, &Error{Kind: Closed}
	}
	e.next++
	// With room for its one completion, so that deliver never waits.
	waiting := make(chan ffi.Completion, 1)
	e.pending[e.next] = waiting
	return e.next, waiting, nil
}

// use calls the engine unless it is closed.
func (e *Engine) use(call func(ffi.Engine) ffi.Status) error {
	e.life.RLock()
	defer e.life.RUnlock()
	if e.closed {
		return &Error{Kind: Closed}
	}
	return failure(call(e.native))
}

type submission func(native ffi.Engine, tag uint64) (uint64, ffi.Status)

// run starts an operation and waits for its end.
func (e *Engine) run(ctx context.Context, submit submission) (ffi.Completion, error) {
	if ctx.Err() != nil {
		return ffi.Completion{}, context.Cause(ctx) //nolint:wrapcheck // The caller's own error.
	}
	tag, waiting, err := e.add()
	if err != nil {
		return ffi.Completion{}, err
	}
	var operation uint64
	err = e.use(func(native ffi.Engine) (status ffi.Status) {
		operation, status = submit(native, tag)
		return status
	})
	if err != nil {
		e.take(tag)
		return ffi.Completion{}, err
	}

	var cause error
	var completion ffi.Completion
	var open bool
	select {
	case completion, open = <-waiting:
	case <-ctx.Done():
		cause = context.Cause(ctx)
		//nolint:errcheck // It fails if the operation has ended: its completion is on its way.
		_ = e.use(func(native ffi.Engine) ffi.Status { return native.Cancel(operation) })
		completion, open = <-waiting
	}
	if !open {
		return ffi.Completion{}, &Error{Kind: Closed, Effect: Uncertain}
	}
	return completion, result(completion, cause)
}

func result(completion ffi.Completion, cause error) error {
	if completion.Outcome == completed {
		return nil
	}
	err := &Error{
		Kind:        Kind(completion.Status.Kind),
		OSCode:      completion.Status.OSCode,
		Effect:      Effect(completion.Effect),
		Transferred: completion.Transferred,
		Lost:        completion.Lost,
	}
	if completion.Outcome == canceled {
		err.Kind = Canceled
	}
	if cause == nil {
		return err
	}
	return errors.Join(cause, err)
}

// Supports tells whether the engine can run an operation of charon, such as "Read".
func (e *Engine) Supports(operation string) (yes bool, err error) {
	err = e.use(func(native ffi.Engine) (status ffi.Status) {
		yes, status = native.Supports(operation)
		return status
	})
	return yes, err
}

// Sleep returns after the time, or when the context ends.
func (e *Engine) Sleep(ctx context.Context, d time.Duration) error {
	_, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Sleep(uint64(max(d, 0)), tag)
	})
	return err
}

// Close cancels what runs, waits for that, and closes the files. A second call does nothing.
func (e *Engine) Close() error {
	err := e.use(ffi.Engine.Shutdown)
	if errors.Is(err, Closed) {
		return nil
	}
	<-e.done
	e.life.Lock()
	defer e.life.Unlock()
	if !e.closed {
		e.closed = true
		e.native.Free()
	}
	return err
}

// Mode tells how to open a file. Combine the modes with |.
type Mode uint32

// The modes.
const (
	ForReading Mode = 1 << iota
	ForWriting
	// Create the file if it does not exist. Needs ForWriting.
	Create
	// Truncate empties the file. Needs ForWriting.
	Truncate
	// Exclusive fails if the file exists. Needs Create.
	Exclusive
)

// File is an open file of an engine, which closes it at the latest.
type File struct {
	engine *Engine
	number uint64
}

// Open opens a file. It waits for the system to do so.
func (e *Engine) Open(path string, mode Mode) (*File, error) {
	file := &File{engine: e}
	err := e.use(func(native ffi.Engine) (status ffi.Status) {
		file.number, status = native.Open(path, uint32(mode))
		return status
	})
	if err != nil {
		return nil, err
	}
	return file, nil
}

// Close closes the file. Busy means that an operation still uses it.
func (f *File) Close() error {
	return f.engine.use(func(native ffi.Engine) ffi.Status { return native.Close(f.number) })
}

// ReadAt reads up to len(p) bytes at an offset. Unlike io.ReaderAt, it may read fewer without an
// error. At the end of the file it returns io.EOF.
func (f *File) ReadAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, &Error{Kind: InvalidInput}
	}
	return f.read(ctx, p, uint64(offset))
}

// Read reads at the file's own position. Windows refuses that for a file that has offsets.
func (f *File) Read(ctx context.Context, p []byte) (int, error) {
	return f.read(ctx, p, ffi.CurrentPosition)
}

func (f *File) read(ctx context.Context, p []byte, offset uint64) (int, error) {
	done, err := f.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Read(f.number, offset, len(p), tag)
	})
	n := copy(p, done.Data)
	if err == nil && n == 0 && len(p) != 0 {
		return 0, io.EOF
	}
	return n, err
}

// WriteAt writes at an offset. It may write fewer bytes than len(p), and then returns
// io.ErrShortWrite.
func (f *File) WriteAt(ctx context.Context, p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, &Error{Kind: InvalidInput}
	}
	return f.write(ctx, p, uint64(offset))
}

// Write writes at the file's own position. Windows refuses that for a file that has offsets.
func (f *File) Write(ctx context.Context, p []byte) (int, error) {
	return f.write(ctx, p, ffi.CurrentPosition)
}

func (f *File) write(ctx context.Context, p []byte, offset uint64) (int, error) {
	done, err := f.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Write(f.number, offset, p, tag)
	})
	n := int(done.Transferred)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}
