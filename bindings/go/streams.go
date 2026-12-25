package charon

import (
	"context"
	"iter"
	"sync"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// window is how many items of a stream wait for the loop before the engine stops it.
const window = 16

// stream holds the items that the loop has not taken yet, a few more than window at most.
type stream struct {
	mu    sync.Mutex
	items []ffi.Completion
	ended bool
	// ready has room for one signal.
	ready chan struct{}
}

func (s *stream) signal() {
	select {
	case s.ready <- struct{}{}:
	default:
	}
}

func (s *stream) give(completion ffi.Completion) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = append(s.items, completion)
	s.signal()
}

func (s *stream) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	s.signal()
}

// take returns the next item, if there is one, and whether the engine is gone.
func (s *stream) take() (item ffi.Completion, some, gone bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.items) == 0 {
		return item, false, s.ended
	}
	item, s.items = s.items[0], s.items[1:]
	return item, true, false
}

// next waits for the next item. It calls stop once if the context ends, and then waits on: the
// stream ends soon.
func (s *stream) next(done *<-chan struct{}, stop func()) (item ffi.Completion, open bool) {
	for {
		item, some, gone := s.take()
		if some || gone {
			return item, some
		}
		select {
		case <-s.ready:
		case <-*done:
			*done = nil
			stop()
		}
	}
}

// stream runs an operation with several completions. Each loop over the result starts it.
func (e *Engine) stream(ctx context.Context, submit submission) iter.Seq2[ffi.Completion, error] {
	return func(yield func(ffi.Completion, error) bool) {
		var none ffi.Completion
		if ctx.Err() != nil {
			yield(none, context.Cause(ctx))
			return
		}
		if e.stepOf(ctx) != nil {
			yield(none, &Error{Kind: Unsupported})
			return
		}
		items := &stream{ready: make(chan struct{}, 1)}
		tag, err := e.add(items)
		if err != nil {
			yield(none, err)
			return
		}
		var operation uint64
		err = e.use(func(native ffi.Engine) (status ffi.Status) {
			operation, status = submit(native, tag)
			return status
		})
		if err != nil {
			e.take(tag)
			yield(none, err)
			return
		}

		stop := func() {
			//nolint:errcheck // It fails if the stream has ended: its completion is on its way.
			_ = e.use(func(native ffi.Engine) ffi.Status { return native.Cancel(operation) })
		}
		done := ctx.Done()
		running := true
		// The loop can end by break, return or panic.
		defer func() {
			if running {
				stop()
				e.discard(items)
			}
		}()
		for taken := uint32(1); ; taken++ {
			item, open := items.next(&done, stop)
			running = open && item.More
			switch {
			case !open:
				yield(none, &Error{Kind: Closed, Effect: Uncertain})
				return
			case !item.More:
				if err := result(item, context.Cause(ctx)); err != nil {
					yield(none, err)
				}
				return
			case !yield(item, nil):
				return
			}
			if taken == window/2 {
				taken = 0
				//nolint:errcheck // It fails if the stream has ended.
				_ = e.use(func(native ffi.Engine) ffi.Status {
					return native.StreamCredit(operation, window/2)
				})
			}
		}
	}
}

// discard waits for the end of a stream and closes the sockets that still came.
func (e *Engine) discard(items *stream) {
	var never <-chan struct{}
	for {
		item, open := items.next(&never, nil)
		if !open || !item.More {
			return
		}
		if item.File {
			//nolint:errcheck // It fails only if the engine is closed, and the socket with it.
			_ = e.use(func(native ffi.Engine) ffi.Status { return native.Close(item.Value) })
		}
	}
}

// bytes gives the data of each item.
func (e *Engine) bytes(ctx context.Context, submit submission) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		for item, err := range e.stream(ctx, submit) {
			if !yield(item.Data, err) {
				return
			}
		}
	}
}

// AcceptStream takes connections until the loop or the context ends, or until an error, which is
// the last item. The error is Busy once no further file fits into the engine. Close each socket.
func (s *Socket) AcceptStream(ctx context.Context) iter.Seq2[*Socket, error] {
	return func(yield func(*Socket, error) bool) {
		connections := s.engine.stream(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
			return native.AcceptStream(s.number, window, tag)
		})
		for item, err := range connections {
			var socket *Socket
			if err == nil {
				socket = &Socket{&File{s.engine, item.Value}}
			}
			if !yield(socket, err) {
				return
			}
		}
	}
}

// ReceiveStream receives until the peer ends, the context ends, or an error, which is the last
// item. Each item has bytes, or one datagram, which may be empty. It needs Config.StreamBuffers.
//
// Leaving the loop early loses the data that has arrived. After the end of the context, the loop
// still gets that data and then the error.
func (s *Socket) ReceiveStream(ctx context.Context) iter.Seq2[[]byte, error] {
	return s.engine.bytes(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReceiveStream(s.number, window, tag)
	})
}

// ReadStream reads a pipe or a device until its end, as Socket.ReceiveStream does for a socket.
func (f *File) ReadStream(ctx context.Context) iter.Seq2[[]byte, error] {
	return f.engine.bytes(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReadStream(f.number, window, tag)
	})
}
