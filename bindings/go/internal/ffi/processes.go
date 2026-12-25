package ffi

// #include "charon.h"
import "C"

import (
	"runtime"
	"unsafe"
)

// Command has the members of charon_command. Each argument and variable ends with a zero byte.
type Command struct {
	Program, Arguments, Environment, Directory []byte
	Input, Output, Error                       uint64
	Inherit                                    bool
}

// Spawn starts to start a program. The library copies the command before this returns.
func (e Engine) Spawn(command Command, tag uint64) (uint64, Status) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	block := func(data []byte) (*C.char, C.size_t) {
		if len(data) == 0 {
			return nil, 0
		}
		pinner.Pin(unsafe.SliceData(data))
		return (*C.char)(unsafe.Pointer(unsafe.SliceData(data))), C.size_t(len(data))
	}
	raw := C.charon_command{
		input: C.uint64_t(command.Input), output: C.uint64_t(command.Output), error: C.uint64_t(command.Error),
	}
	raw.program, raw.program_len = block(command.Program)
	raw.arguments, raw.arguments_len = block(command.Arguments)
	raw.environment, raw.environment_len = block(command.Environment)
	raw.directory, raw.directory_len = block(command.Directory)
	if command.Inherit {
		raw.flags = C.CHARON_SPAWN_INHERIT_ENVIRONMENT
	}
	var operation C.uint64_t
	started := C.charon_spawn(e.raw, &raw, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// WaitChild starts to wait for the end of a child, which can be waited for again after observe.
func (e Engine) WaitChild(child uint64, observe bool, tag uint64) (uint64, Status) {
	var flags C.uint32_t
	if observe {
		flags = C.CHARON_WAIT_OBSERVE
	}
	var operation C.uint64_t
	started := C.charon_wait_child(e.raw, C.uint64_t(child), flags, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// SignalChild sends a signal to a child.
func (e Engine) SignalChild(child uint64, signal uint32) Status {
	return status(C.charon_child_signal(e.raw, C.uint64_t(child), C.uint32_t(signal)))
}

// ReleaseChild forgets a child.
func (e Engine) ReleaseChild(child uint64) Status {
	return status(C.charon_child_release(e.raw, C.uint64_t(child)))
}
