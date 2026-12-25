package charon

import (
	"context"
	"errors"
	"io"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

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
	// Direct bypasses the page cache. It and the modes below are for OpenAt only.
	Direct
	// SequentialAccess tells that the file will be read from start to end.
	SequentialAccess
	// RandomAccess tells that the file will be read in no order.
	RandomAccess
	// SameFileSystem fails if the path leaves the file system where it starts.
	SameFileSystem
	// NoMagicLinks fails if the path goes through a link that the system makes up.
	NoMagicLinks
	// NoSymlinks fails if any part of the path is a symbolic link.
	NoSymlinks
	// Beneath fails if the path leaves the directory where it starts.
	Beneath
	// InRoot treats the directory where the path starts as the root directory.
	InRoot
)

// File is an open file of an engine, which closes it at the latest.
type File struct {
	engine *Engine
	number uint64
}

// Path is a name in the file system. A relative one starts at Directory, an open directory of the
// same engine, or at the current directory if that is nil.
type Path struct {
	Directory *File
	Name      string
}

func (p Path) at() ffi.At {
	if p.Directory == nil {
		return ffi.At{Path: p.Name}
	}
	return ffi.At{Directory: p.Directory.number, Path: p.Name}
}

// At is a path that starts at this open directory.
func (f *File) At(name string) Path { return Path{Directory: f, Name: name} }

// Open opens a file. It waits for the system to do so, on this thread.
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

// OpenAt opens a file on the engine. It takes every mode.
func (e *Engine) OpenAt(ctx context.Context, path Path, mode Mode) (*File, error) {
	done, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.StartOpen(path.at(), uint32(mode), tag)
	})
	if done.Value == 0 {
		return nil, err
	}
	file := &File{engine: e, number: done.Value}
	if err != nil {
		// The context ended, but the file was open by then.
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// Close closes the file. Busy means that an operation still uses it.
func (f *File) Close() error {
	return f.engine.use(func(native ffi.Engine) ffi.Status { return native.Close(f.number) })
}

// CloseContext closes the file on the engine, and reports what the system says only then.
func (f *File) CloseContext(ctx context.Context) error {
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.StartClose(f.number, tag)
	})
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
