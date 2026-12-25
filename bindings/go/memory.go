package charon

import (
	"context"
	"io"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// Memory is address space that Engine.Reserve or Engine.ReserveFiles reserved, in granules of one
// size.
//
// A granule is a buffer that the engine keeps. While an operation uses it, others fail with Busy.
// The address space stays until the engine is closed.
type Memory struct {
	engine *Engine
	number uint64
}

// Reserve reserves address space for count granules. It takes no memory yet. The size of a granule is
// a power of two and at least a page of the system. An engine has at most 16 reservations.
func (e *Engine) Reserve(granule int, count uint32) (*Memory, error) {
	return e.reserve(granule, count, false)
}

// ReserveFiles is as Reserve, but the granules are for Memory.Map. Only the system reads and writes
// them: Memory.Read and Memory.Write refuse them. On Windows a granule has at least 65536 bytes.
func (e *Engine) ReserveFiles(granule int, count uint32) (*Memory, error) {
	return e.reserve(granule, count, true)
}

func (e *Engine) reserve(granule int, count uint32, files bool) (*Memory, error) {
	if granule < 0 {
		return nil, &Error{Kind: InvalidInput}
	}
	memory := &Memory{engine: e}
	err := e.use(func(native ffi.Engine) (status ffi.Status) {
		memory.number, status = native.Reserve(granule, count, files)
		return status
	})
	if err != nil {
		return nil, err
	}
	return memory, nil
}

// Commit puts memory behind granules that have nothing behind them. It reads as zero. Except on
// Linux and Windows this needs QuirkLazyCommit.
func (m *Memory) Commit(ctx context.Context, first, count uint32) error {
	return m.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Commit(m.number, first, count, tag)
	})
}

// Decommit takes the memory of granules away. Their bytes are lost. Except on Linux and Windows
// this needs QuirkDecommitMayLoseGranules.
func (m *Memory) Decommit(ctx context.Context, first, count uint32) error {
	return m.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Decommit(m.number, first, count, tag)
	})
}

// Map maps a file into granules of ReserveFiles. What is read into them changes the file, which is
// open to read and write. The offset is a multiple of the size of a page, and of 65536 on Windows.
// Except on Linux and Windows this needs QuirkMapMayLoseGranules.
func (m *Memory) Map(ctx context.Context, file *File, offset int64, first, count uint32) error {
	start, _, err := span(offset, 0)
	if err != nil {
		return err
	}
	if file.engine != m.engine {
		return &Error{Kind: InvalidInput}
	}
	return m.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Map(m.number, first, count, file.number, start, tag)
	})
}

// Unmap takes a file out of granules. The quirk is that of Map.
func (m *Memory) Unmap(ctx context.Context, first, count uint32) error {
	return m.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Unmap(m.number, first, count, tag)
	})
}

// MemoryAdvice is how a granule will be used. macOS and the BSDs have only MemoryWillNeed.
type MemoryAdvice uint32

// The uses.
const (
	MemoryWillNeed MemoryAdvice = iota + 1
	// MemoryDontNeed makes the granule read as zero.
	MemoryDontNeed
	MemoryCold
	MemoryPageOut
	MemoryPopulateRead
	MemoryPopulateWrite
	MemoryHugePages
	MemoryNoHugePages
)

// Advise tells the system how a granule will be used.
func (m *Memory) Advise(ctx context.Context, granule uint32, advice MemoryAdvice) error {
	return m.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.AdviseMemory(m.number, granule, uint32(advice), tag)
	})
}

// Write copies p to the start of a granule that has memory.
func (m *Memory) Write(ctx context.Context, granule uint32, p []byte) error {
	return m.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.WriteMemory(m.number, granule, p, tag)
	})
}

// Read fills p with the first bytes of a granule that has memory.
func (m *Memory) Read(ctx context.Context, granule uint32, p []byte) error {
	done, err := m.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReadMemory(m.number, granule, len(p), tag)
	})
	copy(p, done.Data)
	return err
}

// ReadFile reads from a file into a granule, at most until the end of the granule. At the end of the
// file it returns io.EOF. The offset can be CurrentPosition.
func (m *Memory) ReadFile(ctx context.Context, granule uint32, file *File, offset int64) (int, error) {
	start, err := position(offset)
	if err != nil {
		return 0, err
	}
	if file.engine != m.engine {
		return 0, &Error{Kind: InvalidInput}
	}
	done, err := m.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReadToMemory(file.number, start, m.number, granule, tag)
	})
	if err == nil && done.Transferred == 0 {
		return 0, io.EOF
	}
	return int(done.Transferred), err
}

// WriteFile writes the first bytes of a granule to a file. It may write fewer than size, and then
// returns io.ErrShortWrite. The offset can be CurrentPosition.
func (m *Memory) WriteFile(
	ctx context.Context, granule uint32, size int, file *File, offset int64,
) (int, error) {
	start, err := position(offset)
	if err != nil {
		return 0, err
	}
	if file.engine != m.engine || size < 0 {
		return 0, &Error{Kind: InvalidInput}
	}
	done, err := m.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.WriteFromMemory(file.number, start, m.number, granule, size, tag)
	})
	n := int(done.Transferred)
	if err == nil && n < size {
		err = io.ErrShortWrite
	}
	return n, err
}
