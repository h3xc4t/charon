package ffi

// #include "charon.h"
import "C"

import "unsafe"

// Reserve reserves address space, for files or for memory.
func (e Engine) Reserve(granule int, count uint32, files bool) (uint64, Status) {
	var kind C.uint32_t = C.CHARON_RESERVE_MEMORY
	if files {
		kind = C.CHARON_RESERVE_FILES
	}
	var reservation C.uint64_t
	made := C.charon_reserve(e.raw, C.size_t(granule), C.uint32_t(count), kind, &reservation)
	return uint64(reservation), status(made)
}

// Commit starts to put memory behind granules.
func (e Engine) Commit(memory uint64, first, count uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_commit(e.raw, C.uint64_t(memory), C.uint32_t(first), C.uint32_t(count), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Decommit starts to take the memory of granules away.
func (e Engine) Decommit(memory uint64, first, count uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_decommit(e.raw, C.uint64_t(memory), C.uint32_t(first), C.uint32_t(count), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Map starts to map a file into granules.
func (e Engine) Map(memory uint64, first, count uint32, file, offset uint64, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_map(e.raw, C.uint64_t(memory), C.uint32_t(first), C.uint32_t(count),
		C.uint64_t(file), C.uint64_t(offset), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Unmap starts to take a file out of granules.
func (e Engine) Unmap(memory uint64, first, count uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_unmap(e.raw, C.uint64_t(memory), C.uint32_t(first), C.uint32_t(count), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// AdviseMemory starts to tell how a granule will be used.
func (e Engine) AdviseMemory(memory uint64, granule, advice uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_advise_memory(e.raw, C.uint64_t(memory), C.uint32_t(granule), C.uint32_t(advice), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// WriteMemory starts to write to a granule. The library copies data before this returns.
func (e Engine) WriteMemory(memory uint64, granule uint32, data []byte, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_write_memory(e.raw, C.uint64_t(memory), C.uint32_t(granule),
		(*C.uint8_t)(unsafe.SliceData(data)), C.size_t(len(data)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// ReadMemory starts to copy the start of a granule.
func (e Engine) ReadMemory(memory uint64, granule uint32, size int, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_read_memory(e.raw, C.uint64_t(memory), C.uint32_t(granule), C.size_t(size), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// ReadToMemory starts to read from a file into a granule.
func (e Engine) ReadToMemory(file, offset, memory uint64, granule uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_read_to_memory(e.raw, C.uint64_t(file), C.uint64_t(offset),
		C.uint64_t(memory), C.uint32_t(granule), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// WriteFromMemory starts to write the start of a granule to a file.
func (e Engine) WriteFromMemory(file, offset, memory uint64, granule uint32, size int, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_write_from_memory(e.raw, C.uint64_t(file), C.uint64_t(offset),
		C.uint64_t(memory), C.uint32_t(granule), C.size_t(size), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}
