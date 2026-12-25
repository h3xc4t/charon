// Package ffi calls the C API of charon. No other package uses cgo or unsafe.
package ffi

/*
#cgo CFLAGS: -I${SRCDIR}/../../../c/include
#cgo LDFLAGS: -L${SRCDIR}/../../../c/target/release
#cgo windows LDFLAGS: -lcharon_c.dll
#cgo !windows LDFLAGS: -lcharon_c -Wl,-rpath,${SRCDIR}/../../../c/target/release
#include "charon.h"
*/
import "C"

import "unsafe"

// Forever waits without a limit.
const Forever = uint64(C.CHARON_FOREVER)

// CurrentPosition uses the file's own position.
const CurrentPosition = uint64(C.CHARON_CURRENT_POSITION)

// Engine is an engine of the library. Its methods are safe for concurrent use, except Free.
type Engine struct {
	raw *C.charon_engine
}

// Status is what a call returned. Kind 0 is success.
type Status struct {
	Kind   uint32
	OSCode int32
}

// Completion is how one operation ended. Data is a copy in Go memory.
type Completion struct {
	Tag uint64
	// Value is what the operation gave: the number of an opened file, or 0.
	Value uint64
	// Metadata is set for Stat.
	Metadata    *Metadata
	Data        []byte
	Outcome     uint32
	Effect      uint32
	Transferred uint32
	Lost        uint32
	Status      Status
}

func status(raw C.charon_error) Status {
	return Status{Kind: uint32(raw.kind), OSCode: int32(raw.os_code)}
}

// ErrorName is the name of an error kind.
func ErrorName(kind uint32) string {
	return C.GoString(C.charon_error_name(C.uint32_t(kind)))
}

// Compatible tells whether the library has the interface of the header.
func Compatible() bool {
	return C.charon_abi_version() == C.CHARON_ABI_VERSION
}

// Config has the members of charon_config.
type Config struct {
	Capacity, Workers, Quirks, Backends, RingEntries uint32
	ElasticWorkers, ElasticIdleMS, ReleaseGraceMS    uint32
}

// New starts an engine.
func New(config Config) (Engine, Status) {
	raw := C.charon_config{
		size:             C.uint32_t(unsafe.Sizeof(C.charon_config{})),
		capacity:         C.uint32_t(config.Capacity),
		workers:          C.uint32_t(config.Workers),
		quirks:           C.uint32_t(config.Quirks),
		backends:         C.uint32_t(config.Backends),
		ring_entries:     C.uint32_t(config.RingEntries),
		elastic_workers:  C.uint32_t(config.ElasticWorkers),
		elastic_idle_ms:  C.uint32_t(config.ElasticIdleMS),
		release_grace_ms: C.uint32_t(config.ReleaseGraceMS),
	}
	var engine *C.charon_engine
	made := C.charon_engine_new(&raw, &engine)
	return Engine{raw: engine}, status(made)
}

// Shutdown cancels what runs and accepts nothing more.
func (e Engine) Shutdown() Status { return status(C.charon_engine_shutdown(e.raw)) }

// Free waits until nothing runs and releases the engine. Nothing may use it any more.
func (e Engine) Free() { C.charon_engine_free(&e.raw) }

// text is the address of the bytes of s, for one call.
func text(s string) *C.char { return (*C.char)(unsafe.Pointer(unsafe.StringData(s))) }

// Supports tells whether the engine runs an operation.
func (e Engine) Supports(name string) (bool, Status) {
	var yes C.uint8_t
	called := C.charon_engine_supports(e.raw, text(name), C.size_t(len(name)), &yes)
	return yes != 0, status(called)
}

// Open opens a file.
func (e Engine) Open(path string, flags uint32) (uint64, Status) {
	var file C.uint64_t
	opened := C.charon_file_open(e.raw, text(path), C.size_t(len(path)), C.uint32_t(flags), &file)
	return uint64(file), status(opened)
}

// Close closes a file.
func (e Engine) Close(file uint64) Status {
	return status(C.charon_file_close(e.raw, C.uint64_t(file)))
}

// Read starts to read.
func (e Engine) Read(file, offset uint64, size int, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_read(e.raw, C.uint64_t(file), C.uint64_t(offset), C.size_t(size),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Write starts to write. The library copies data before this returns.
func (e Engine) Write(file, offset uint64, data []byte, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_write(e.raw, C.uint64_t(file), C.uint64_t(offset),
		(*C.uint8_t)(unsafe.SliceData(data)), C.size_t(len(data)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Sleep starts a timer.
func (e Engine) Sleep(nanoseconds, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_sleep(e.raw, C.uint64_t(nanoseconds), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Cancel asks to stop an operation.
func (e Engine) Cancel(operation uint64) Status {
	return status(C.charon_cancel(e.raw, C.uint64_t(operation)))
}

// Wait takes the next completion.
func (e Engine) Wait(limit uint64) (Completion, Status) {
	var raw C.charon_completion
	if taken := status(C.charon_wait(e.raw, C.uint64_t(limit), &raw)); taken.Kind != 0 {
		return Completion{}, taken
	}
	defer C.charon_completion_free(&raw)
	var data []byte
	if raw.data_len != 0 {
		data = append(data, unsafe.Slice((*byte)(unsafe.Pointer(raw.data)), int(raw.data_len))...)
	}
	return Completion{
		Tag:         uint64(raw.tag),
		Value:       uint64(raw.value),
		Metadata:    metadata(&raw),
		Data:        data,
		Outcome:     uint32(raw.outcome),
		Effect:      uint32(raw.effect),
		Transferred: uint32(raw.transferred),
		Lost:        uint32(raw.lost),
		Status:      status(raw.error),
	}, Status{}
}
