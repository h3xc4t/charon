package ffi

// #include "charon.h"
import "C"

import "runtime"

// Word is a number that operations wait on.
type Word struct {
	raw *C.charon_word
}

// NewWord creates a word, which is freed once nothing refers to it.
func NewWord(value uint32) (*Word, Status) {
	word := &Word{}
	made := status(C.charon_word_new(C.uint32_t(value), &word.raw))
	if made.Kind == 0 {
		runtime.AddCleanup(word, func(raw *C.charon_word) { C.charon_word_free(&raw) }, word.raw)
	}
	return word, made
}

// Load returns the value. It cannot fail for a word.
func (w *Word) Load() uint32 {
	var value C.uint32_t
	_ = C.charon_word_load(w.raw, &value)
	runtime.KeepAlive(w)
	return uint32(value)
}

// Store changes the value. It cannot fail for a word.
func (w *Word) Store(value uint32) {
	_ = C.charon_word_store(w.raw, C.uint32_t(value))
	runtime.KeepAlive(w)
}

// Add adds, and returns what the value was before. It cannot fail for a word.
func (w *Word) Add(number uint32) uint32 {
	var before C.uint32_t
	_ = C.charon_word_add(w.raw, C.uint32_t(number), &before)
	runtime.KeepAlive(w)
	return uint32(before)
}

// WaitWord starts to wait for a wake.
func (e Engine) WaitWord(word *Word, expected uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_word_wait(e.raw, word.raw, C.uint32_t(expected), C.uint64_t(tag), &operation)
	runtime.KeepAlive(word)
	return uint64(operation), status(started)
}

// WakeWord starts to wake waits.
func (e Engine) WakeWord(word *Word, most uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_word_wake(e.raw, word.raw, C.uint32_t(most), C.uint64_t(tag), &operation)
	runtime.KeepAlive(word)
	return uint64(operation), status(started)
}

// PipeServer creates a server end of a named pipe.
func (e Engine) PipeServer(name string, flags uint32) (uint64, Status) {
	var file C.uint64_t
	made := C.charon_pipe_server(e.raw, text(name), C.size_t(len(name)), C.uint32_t(flags), &file)
	return uint64(file), status(made)
}
