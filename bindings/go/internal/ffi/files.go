package ffi

// #include "charon.h"
import "C"

import "unsafe"

// Metadata is the record charon_metadata.
type Metadata struct {
	Known, Kind, Permissions, Links uint32
	Size, Inode                     uint64
	Seconds                         int64
	Nanoseconds                     uint32
}

// At is a path that starts at an open directory, or at the current one if Directory is 0.
type At struct {
	Directory uint64
	Path      string
}

func (a At) directory() C.uint64_t { return C.uint64_t(a.Directory) }

func (a At) path() *C.char { return text(a.Path) }

func (a At) size() C.size_t { return C.size_t(len(a.Path)) }

func metadata(raw *C.charon_completion) *Metadata {
	var found C.charon_metadata
	if C.charon_completion_metadata(raw, &found).kind != 0 {
		return nil
	}
	return &Metadata{
		Known:       uint32(found.known),
		Kind:        uint32(found.kind),
		Permissions: uint32(found.permissions),
		Links:       uint32(found.links),
		Size:        uint64(found.size),
		Inode:       uint64(found.inode),
		Seconds:     int64(found.modified_seconds),
		Nanoseconds: uint32(found.modified_nanoseconds),
	}
}

// StartOpen starts to open a file.
func (e Engine) StartOpen(at At, flags uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_open(e.raw, at.directory(), at.path(), at.size(), C.uint32_t(flags),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// StartClose starts to close a file.
func (e Engine) StartClose(file, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_close(e.raw, C.uint64_t(file), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Stat starts to read metadata.
func (e Engine) Stat(at At, flags uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_stat(e.raw, at.directory(), at.path(), at.size(), C.uint32_t(flags),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Sync starts to write a file through to storage.
func (e Engine) Sync(file uint64, dataOnly bool, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	var only C.uint32_t
	if dataOnly {
		only = 1
	}
	started := C.charon_sync(e.raw, C.uint64_t(file), only, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// SyncRange starts to write a range to storage.
func (e Engine) SyncRange(file, offset, size uint64, flags uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_sync_range(e.raw, C.uint64_t(file), C.uint64_t(offset), C.uint64_t(size),
		C.uint32_t(flags), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Allocate starts to change the space of a range.
func (e Engine) Allocate(file, offset, size uint64, mode uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_allocate(e.raw, C.uint64_t(file), C.uint64_t(offset), C.uint64_t(size),
		C.uint32_t(mode), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Truncate starts to set the length of a file.
func (e Engine) Truncate(file, size, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_truncate(e.raw, C.uint64_t(file), C.uint64_t(size), C.uint64_t(tag),
		&operation)
	return uint64(operation), status(started)
}

// Advise starts to tell how a range will be used.
func (e Engine) Advise(file, offset, size uint64, advice uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_advise(e.raw, C.uint64_t(file), C.uint64_t(offset), C.uint64_t(size),
		C.uint32_t(advice), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// CreateDirectory starts to create a directory.
func (e Engine) CreateDirectory(at At, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_create_directory(e.raw, at.directory(), at.path(), at.size(),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// RemoveFile starts to remove a file.
func (e Engine) RemoveFile(at At, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_remove_file(e.raw, at.directory(), at.path(), at.size(), C.uint64_t(tag),
		&operation)
	return uint64(operation), status(started)
}

// RemoveDirectory starts to remove an empty directory.
func (e Engine) RemoveDirectory(at At, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_remove_directory(e.raw, at.directory(), at.path(), at.size(),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Rename starts to rename a file or directory.
func (e Engine) Rename(from, to At, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_rename(e.raw, from.directory(), from.path(), from.size(), to.directory(),
		to.path(), to.size(), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Symlink starts to create a symbolic link.
func (e Engine) Symlink(target string, link At, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_symlink(e.raw, text(target), C.size_t(len(target)), link.directory(),
		link.path(), link.size(), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Link starts to give a file another name.
func (e Engine) Link(from, to At, flags uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_link(e.raw, from.directory(), from.path(), from.size(), to.directory(),
		to.path(), to.size(), C.uint32_t(flags), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// owner is the path of an attribute's file, or null for an open file.
func owner(file uint64, path string) *C.char {
	if file != 0 {
		return nil
	}
	return text(path)
}

// GetAttribute starts to read an extended attribute of an open file, or of a path if file is 0.
func (e Engine) GetAttribute(file uint64, path, name string, size int, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_get_attribute(e.raw, C.uint64_t(file), owner(file, path),
		C.size_t(len(path)), text(name), C.size_t(len(name)), C.size_t(size), C.uint64_t(tag),
		&operation)
	return uint64(operation), status(started)
}

// SetAttribute starts to write an extended attribute. The library copies value.
func (e Engine) SetAttribute(
	file uint64, path, name string, value []byte, mode uint32, tag uint64,
) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_set_attribute(e.raw, C.uint64_t(file), owner(file, path),
		C.size_t(len(path)), text(name), C.size_t(len(name)),
		(*C.uint8_t)(unsafe.SliceData(value)), C.size_t(len(value)), C.uint32_t(mode),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Lock starts to lock a range.
func (e Engine) Lock(file, offset, size uint64, flags uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_lock(e.raw, C.uint64_t(file), C.uint64_t(offset), C.uint64_t(size),
		C.uint32_t(flags), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Unlock starts to release a lock.
func (e Engine) Unlock(file, offset, size, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_unlock(e.raw, C.uint64_t(file), C.uint64_t(offset), C.uint64_t(size),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Pipe starts to create a pipe.
func (e Engine) Pipe(tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_pipe(e.raw, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Splice starts to move bytes between a pipe and a file.
func (e Engine) Splice(from, fromOffset, to, toOffset uint64, size uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_splice(e.raw, C.uint64_t(from), C.uint64_t(fromOffset), C.uint64_t(to),
		C.uint64_t(toOffset), C.uint32_t(size), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Transfer starts to move bytes between two files, by the way that they allow.
func (e Engine) Transfer(from, fromOffset, to, toOffset uint64, size uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_transfer(e.raw, C.uint64_t(from), C.uint64_t(fromOffset), C.uint64_t(to),
		C.uint64_t(toOffset), C.uint32_t(size), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Tee starts to copy bytes from one pipe to another.
func (e Engine) Tee(from, to uint64, size uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_tee(e.raw, C.uint64_t(from), C.uint64_t(to), C.uint32_t(size), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}
