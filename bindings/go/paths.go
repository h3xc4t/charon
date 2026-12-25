package charon

import (
	"context"
	"time"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// do runs an operation that gives nothing but its outcome.
func (e *Engine) do(ctx context.Context, submit submission) error {
	_, err := e.run(ctx, submit)
	return err
}

// span checks and converts an offset and a length.
func span(offset, length int64) (start, size uint64, err error) {
	if offset < 0 || length < 0 {
		return 0, 0, &Error{Kind: InvalidInput}
	}
	return uint64(offset), uint64(length), nil
}

// Links tells what to do with a symbolic link at the end of a path.
type Links uint32

// The choices.
const (
	Follow Links = iota
	NoFollow
)

// FileKind is what a file is.
type FileKind uint32

// The kinds.
const (
	OtherKind FileKind = iota
	RegularFile
	Directory
	Symlink
	Fifo
	SocketFile
	CharacterDevice
	BlockDevice
)

// Metadata is what the system told about a file. A nil field is unknown.
type Metadata struct {
	Kind        *FileKind
	Permissions *uint32
	Size        *uint64
	Links       *uint32
	Inode       *uint64
	Modified    *time.Time
}

const (
	knowsKind = 1 << iota
	knowsPermissions
	knowsSize
	knowsLinks
	knowsInode
	knowsModified
)

func described(raw *ffi.Metadata) Metadata {
	var found Metadata
	if raw == nil {
		return found
	}
	kind := FileKind(raw.Kind)
	modified := time.Unix(raw.Seconds, int64(raw.Nanoseconds))
	if raw.Known&knowsKind != 0 {
		found.Kind = &kind
	}
	if raw.Known&knowsPermissions != 0 {
		found.Permissions = &raw.Permissions
	}
	if raw.Known&knowsSize != 0 {
		found.Size = &raw.Size
	}
	if raw.Known&knowsLinks != 0 {
		found.Links = &raw.Links
	}
	if raw.Known&knowsInode != 0 {
		found.Inode = &raw.Inode
	}
	if raw.Known&knowsModified != 0 {
		found.Modified = &modified
	}
	return found
}

// Stat reads the metadata of a file.
func (e *Engine) Stat(ctx context.Context, path Path, links Links) (Metadata, error) {
	done, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Stat(path.at(), uint32(links), tag)
	})
	return described(done.Metadata), err
}

// CreateDirectory creates a directory.
func (e *Engine) CreateDirectory(ctx context.Context, path Path) error {
	return e.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.CreateDirectory(path.at(), tag)
	})
}

// RemoveFile removes a file, or a symbolic link itself.
func (e *Engine) RemoveFile(ctx context.Context, path Path) error {
	return e.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.RemoveFile(path.at(), tag)
	})
}

// RemoveDirectory removes an empty directory.
func (e *Engine) RemoveDirectory(ctx context.Context, path Path) error {
	return e.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.RemoveDirectory(path.at(), tag)
	})
}

// Rename renames a file or directory. It replaces a file that has the new name.
func (e *Engine) Rename(ctx context.Context, from, to Path) error {
	return e.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Rename(from.at(), to.at(), tag)
	})
}

// Symlink creates a symbolic link that says target.
func (e *Engine) Symlink(ctx context.Context, target string, link Path) error {
	return e.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Symlink(target, link.at(), tag)
	})
}

// Link gives a file another name.
func (e *Engine) Link(ctx context.Context, from, to Path, links Links) error {
	return e.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Link(from.at(), to.at(), uint32(links), tag)
	})
}

// Sync writes the file through to storage.
func (f *File) Sync(ctx context.Context) error { return f.sync(ctx, false) }

// SyncData is Sync without metadata that reading the data does not need.
func (f *File) SyncData(ctx context.Context) error { return f.sync(ctx, true) }

func (f *File) sync(ctx context.Context, dataOnly bool) error {
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Sync(f.number, dataOnly, tag)
	})
}

// SyncStep is a step of SyncRange. Combine the steps with |.
type SyncStep uint32

// The steps.
const (
	// WaitBefore first waits for writes of the range that already run.
	WaitBefore SyncStep = 1 << iota
	// StartWrite starts to write the range.
	StartWrite
	// WaitAfter waits until the range is written.
	WaitAfter
)

// SyncRange writes a range to storage, without any metadata: the data may not survive a power
// failure. A length of 0 means up to the end.
func (f *File) SyncRange(ctx context.Context, offset, length int64, steps SyncStep) error {
	start, size, err := span(offset, length)
	if err != nil {
		return err
	}
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SyncRange(f.number, start, size, uint32(steps), tag)
	})
}

// Allocation is what Allocate does with a range.
type Allocation uint32

// The choices.
const (
	// Reserve space, and make the file longer if the range ends after it.
	Reserve Allocation = iota
	// ReserveKeepSize reserves space and keeps the file's length.
	ReserveKeepSize
	// PunchHole releases the space, which then reads as zeros.
	PunchHole
	// ZeroRange makes the range read as zeros.
	ZeroRange
)

// Allocate changes the space of a range of the file.
func (f *File) Allocate(ctx context.Context, offset, length int64, what Allocation) error {
	start, size, err := span(offset, length)
	if err != nil {
		return err
	}
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Allocate(f.number, start, size, uint32(what), tag)
	})
}

// Truncate sets the length of the file. What is added reads as zeros.
func (f *File) Truncate(ctx context.Context, length int64) error {
	_, size, err := span(0, length)
	if err != nil {
		return err
	}
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Truncate(f.number, size, tag)
	})
}

// Advice is how a range of a file will be used.
type Advice uint32

// The uses.
const (
	NormalUse Advice = iota
	RandomUse
	SequentialUse
	WillNeed
	DontNeed
	NoReuse
)

// Advise tells the system how a range will be used. A length of 0 means up to the end.
func (f *File) Advise(ctx context.Context, offset, length int64, advice Advice) error {
	start, size, err := span(offset, length)
	if err != nil {
		return err
	}
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Advise(f.number, start, size, uint32(advice), tag)
	})
}

// Lock tells how to lock. Combine the flags with |. Without any, the lock is exclusive and waits.
type Lock uint32

// The flags.
const (
	// Shared lets others hold a shared lock too.
	Shared Lock = 1 << iota
	// NoWait fails with WouldBlock if another holds the lock.
	NoWait
)

// Lock locks a range, or the whole file if offset and length are 0. The lock ends with Unlock or
// when the file is closed.
func (f *File) Lock(ctx context.Context, offset, length int64, how Lock) error {
	start, size, err := span(offset, length)
	if err != nil {
		return err
	}
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Lock(f.number, start, size, uint32(how), tag)
	})
}

// Unlock releases a lock, given as for Lock.
func (f *File) Unlock(ctx context.Context, offset, length int64) error {
	start, size, err := span(offset, length)
	if err != nil {
		return err
	}
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Unlock(f.number, start, size, tag)
	})
}

// AttributeMode tells whether an extended attribute may or must exist.
type AttributeMode uint32

// The choices.
const (
	SetAttribute AttributeMode = iota
	CreateAttribute
	ReplaceAttribute
)

func (e *Engine) attribute(
	ctx context.Context, file uint64, path, name string, limit int,
) ([]byte, error) {
	if limit < 0 {
		return nil, &Error{Kind: InvalidInput}
	}
	done, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.GetAttribute(file, path, name, limit, tag)
	})
	return done.Data, err
}

// Attribute reads an extended attribute of up to limit bytes.
func (e *Engine) Attribute(ctx context.Context, path, name string, limit int) ([]byte, error) {
	return e.attribute(ctx, 0, path, name, limit)
}

// Attribute reads an extended attribute of up to limit bytes.
func (f *File) Attribute(ctx context.Context, name string, limit int) ([]byte, error) {
	return f.engine.attribute(ctx, f.number, "", name, limit)
}

// SetAttribute writes an extended attribute.
func (e *Engine) SetAttribute(
	ctx context.Context, path, name string, value []byte, mode AttributeMode,
) error {
	return e.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SetAttribute(0, path, name, value, uint32(mode), tag)
	})
}

// SetAttribute writes an extended attribute.
func (f *File) SetAttribute(
	ctx context.Context, name string, value []byte, mode AttributeMode,
) error {
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SetAttribute(f.number, "", name, value, uint32(mode), tag)
	})
}
