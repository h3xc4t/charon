package charon

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// chain is what the steps of one call of Engine.Chain share.
type chain struct {
	engine *Engine
	native ffi.Engine
	// started is closed once the chain is submitted, or refused with err.
	started chan struct{}
	err     error
}

// step is one operation of a chain. The context of its function carries it.
type step struct {
	chain    *chain
	used     atomic.Bool
	recorded chan struct{}
}

type stepKey struct{}

// stepOf returns the step whose operation the engine is to collect, or nil.
func (e *Engine) stepOf(ctx context.Context) *step {
	found, ok := ctx.Value(stepKey{}).(*step)
	if !ok || found.chain.engine != e {
		return nil
	}
	return found
}

// record collects the operation of a step, and waits until the chain has started.
func (s *step) record(tag uint64, submit submission) error {
	if !s.used.CompareAndSwap(false, true) {
		return &Error{Kind: InvalidInput}
	}
	_, status := submit(s.chain.native, tag)
	if err := failure(status); err != nil {
		return err
	}
	close(s.recorded)
	<-s.chain.started
	return s.chain.err
}

// Chain runs operations one after another. Each step is a function that starts one operation of this
// engine with the context that it gets, and returns its error:
//
//	err := engine.Chain(ctx,
//		func(ctx context.Context) error { _, err := file.WriteAt(ctx, data, 0); return err },
//		func(ctx context.Context) error { return file.Sync(ctx) },
//	)
//
// The operations start once all steps have called theirs. Each starts once the one before it has
// completed in full. If one fails, is canceled or moves less than asked, the later ones fail with
// Canceled and have no effect. If a step starts none, or the engine refuses one, nothing starts.
// Chain returns the error of the first step that failed, after all have returned.
//
// A chain has up to 64 operations on open files, sockets, devices, memory and words, or on paths. What
// opens, closes or passes a file cannot be in it, nor streams, processes and computing.
func (e *Engine) Chain(ctx context.Context, steps ...func(ctx context.Context) error) error {
	if len(steps) == 0 {
		return &Error{Kind: InvalidInput}
	}
	native, made := ffi.NewChain()
	if err := failure(made); err != nil {
		return err
	}
	defer native.Free()
	all := &chain{engine: e, native: native, started: make(chan struct{})}
	returned := make([]chan error, 0, len(steps))
	for _, run := range steps {
		this := &step{chain: all, recorded: make(chan struct{})}
		done := make(chan error, 1)
		returned = append(returned, done)
		go func() { done <- run(context.WithValue(ctx, stepKey{}, this)) }()
		select {
		case <-this.recorded:
			continue
		case err := <-done:
			// It started nothing.
			if err == nil {
				err = &Error{Kind: InvalidInput}
			}
			done <- err
			all.err = &Error{Kind: Canceled}
		}
		break
	}
	if all.err == nil {
		all.err = e.submitChain(native, len(steps))
	}
	close(all.started)
	var first error
	for _, done := range returned {
		if err := <-done; first == nil || all.err != nil && err != nil {
			first = err
		}
	}
	return first
}

func (e *Engine) submitChain(chain ffi.Engine, count int) error {
	return e.use(func(native ffi.Engine) ffi.Status {
		return native.SubmitChain(chain, make([]uint64, count))
	})
}

// Deadline cancels the operation before it in a chain of two, unless that ends within the time. It
// returns nil if the time ran out, and Canceled if not. Only io_uring can do this, and not for each
// operation: File.Sync is one that it refuses.
func (e *Engine) Deadline(ctx context.Context, d time.Duration) error {
	_, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Deadline(uint64(max(d, 0)), tag)
	})
	return err
}
