// Package charon runs completion-based system calls. It is provisional.
//
// Each call blocks its goroutine, not a thread. If its context ends, the operation is canceled and
// the call returns once the operation has ended.
package charon

import (
	"context"
	"errors"
	"math"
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
	// Quirks are none by default.
	Quirks Quirks
	// Backends are all by default.
	Backends Backends
	// RingEntries is the number of submission entries of Linux io_uring. 0 means 256.
	RingEntries uint32
	// ElasticWorkers is the number of threads that the engine may add under load.
	ElasticWorkers uint32
	// ElasticIdle is how long such a thread waits for work before it ends. 0 means 10 seconds.
	ElasticIdle time.Duration
	// ReleaseGrace is the longest wait of Close under QuirkLeakUnreleasedZeroCopy. 0 means 5
	// seconds.
	ReleaseGrace time.Duration
	// StreamBuffers is the number of buffers for ReceiveStream and ReadStream, a power of two up to
	// 32768. 0 means that the engine has no such streams.
	StreamBuffers uint32
	// StreamBufferSize is the size of each. 0 means 4096 bytes.
	StreamBufferSize uint32
}

// milliseconds rounds up, so that a short time does not become the default.
func milliseconds(d time.Duration) (uint32, bool) {
	if d < 0 || d > math.MaxUint32*time.Millisecond {
		return 0, false
	}
	return uint32((d + time.Millisecond - 1) / time.Millisecond), true
}

// Engine runs operations on a thread of its own. It is safe for concurrent use. Close it.
type Engine struct {
	// Held for reading during each call, so that Close releases an engine that nothing uses.
	life   sync.RWMutex
	native ffi.Engine
	closed bool

	mu      sync.Mutex
	pending map[uint64]receiver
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
	idle, idleFits := milliseconds(config.ElasticIdle)
	grace, graceFits := milliseconds(config.ReleaseGrace)
	if !idleFits || !graceFits {
		return nil, &Error{Kind: InvalidInput}
	}
	native, status := ffi.New(ffi.Config{
		Capacity:         config.Capacity,
		StreamBuffers:    config.StreamBuffers,
		StreamBufferSize: config.StreamBufferSize,
		Workers:          config.Workers,
		Quirks:           uint32(config.Quirks),
		Backends:         uint32(config.Backends),
		RingEntries:      config.RingEntries,
		ElasticWorkers:   config.ElasticWorkers,
		ElasticIdleMS:    idle,
		ReleaseGraceMS:   grace,
	})
	if err := failure(status); err != nil {
		return nil, err
	}
	e := &Engine{
		native:  native,
		pending: make(map[uint64]receiver),
		done:    make(chan struct{}),
	}
	go e.deliver()
	return e, nil
}

// receiver takes the completions of one operation. It must not block.
type receiver interface {
	give(completion ffi.Completion)
	// end tells that the engine is gone and no completion comes.
	end()
}

// single has room for the one completion of an operation.
type single chan ffi.Completion

func (s single) give(completion ffi.Completion) { s <- completion }
func (s single) end()                           { close(s) }

// deliver passes completions on until the engine is shut down.
func (e *Engine) deliver() {
	defer close(e.done)
	for {
		completion, status := e.native.Wait(ffi.Forever)
		if status.Kind != 0 {
			break
		}
		if completion.More {
			e.find(completion.Tag).give(completion)
		} else {
			e.take(completion.Tag).give(completion)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ended = true
	for _, waiting := range e.pending {
		waiting.end()
	}
	clear(e.pending)
}

func (e *Engine) find(tag uint64) receiver {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pending[tag]
}

func (e *Engine) take(tag uint64) receiver {
	e.mu.Lock()
	defer e.mu.Unlock()
	waiting := e.pending[tag]
	delete(e.pending, tag)
	return waiting
}

func (e *Engine) add(waiting receiver) (uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		return 0, &Error{Kind: Closed}
	}
	e.next++
	e.pending[e.next] = waiting
	return e.next, nil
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
	waiting := make(single, 1)
	tag, err := e.add(waiting)
	if err != nil {
		return ffi.Completion{}, err
	}
	var operation uint64
	if step := e.stepOf(ctx); step != nil {
		err = step.record(tag, submit)
	} else {
		err = e.use(func(native ffi.Engine) (status ffi.Status) {
			operation, status = submit(native, tag)
			return status
		})
	}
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
		_ = e.use(func(native ffi.Engine) ffi.Status {
			if operation == 0 { // Of a chain.
				return native.CancelTag(tag)
			}
			return native.Cancel(operation)
		})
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
