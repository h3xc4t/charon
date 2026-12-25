package ffi

// #include "charon.h"
import "C"

import "unsafe"

// NewChain creates a chain, which takes operations like an engine, but starts none. Free frees it.
func NewChain() (Engine, Status) {
	var chain *C.charon_engine
	made := C.charon_chain_new(&chain)
	return Engine{raw: chain}, status(made)
}

// SubmitChain starts what the chain has, and writes a number for each. There is at least one.
func (e Engine) SubmitChain(chain Engine, operations []uint64) Status {
	numbers := (*C.uint64_t)(unsafe.Pointer(unsafe.SliceData(operations)))
	return status(C.charon_chain_submit(e.raw, chain.raw, numbers, C.size_t(len(operations))))
}

// Deadline bounds the operation before it in a chain.
func (e Engine) Deadline(nanoseconds, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_deadline(e.raw, C.uint64_t(nanoseconds), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// CancelTag asks to stop the operations with a tag.
func (e Engine) CancelTag(tag uint64) Status {
	return status(C.charon_cancel_tag(e.raw, C.uint64_t(tag)))
}
