package ffi

// #include "charon.h"
import "C"
import "unsafe"

// DeviceFunction is a function for a device that takes at most one number.
type DeviceFunction int

// The functions.
const (
	Watch DeviceFunction = iota
	FenceWait
	SerialDiscard
	SerialExclusive
	SerialDrain
	SerialWait
	I2CFunctions
	I2CSelect
	PipeConnect
	PipeDisconnect
)

// Serial has the members of charon_serial.
type Serial struct {
	Baud, DataBits, Parity, StopBits, Flow uint32
}

// Device starts an operation on a device. The input is ignored if the function has none.
func (e Engine) Device(function DeviceFunction, file uint64, input uint32, tag uint64) (uint64, Status) {
	number, mark := C.uint64_t(file), C.uint64_t(tag)
	var operation C.uint64_t
	var started C.charon_error
	switch function {
	case Watch:
		started = C.charon_watch(e.raw, number, C.uint32_t(input), mark, &operation)
	case FenceWait:
		started = C.charon_fence_wait(e.raw, number, mark, &operation)
	case SerialDiscard:
		started = C.charon_serial_discard(e.raw, number, C.uint32_t(input), mark, &operation)
	case SerialExclusive:
		started = C.charon_serial_exclusive(e.raw, number, C.uint32_t(input), mark, &operation)
	case SerialDrain:
		started = C.charon_serial_drain(e.raw, number, mark, &operation)
	case SerialWait:
		started = C.charon_serial_wait(e.raw, number, C.uint32_t(input), mark, &operation)
	case I2CFunctions:
		started = C.charon_i2c_functions(e.raw, number, mark, &operation)
	case I2CSelect:
		started = C.charon_i2c_select(e.raw, number, C.uint8_t(input), mark, &operation)
	case PipeConnect:
		started = C.charon_pipe_connect(e.raw, number, mark, &operation)
	case PipeDisconnect:
		started = C.charon_pipe_disconnect(e.raw, number, mark, &operation)
	}
	return uint64(operation), status(started)
}

// ConfigureSerial starts to set up a serial line.
func (e Engine) ConfigureSerial(file uint64, settings Serial, tag uint64) (uint64, Status) {
	raw := C.charon_serial{
		baud:      C.uint32_t(settings.Baud),
		data_bits: C.uint32_t(settings.DataBits),
		parity:    C.uint32_t(settings.Parity),
		stop_bits: C.uint32_t(settings.StopBits),
		flow:      C.uint32_t(settings.Flow),
	}
	var operation C.uint64_t
	started := C.charon_serial_configure(e.raw, C.uint64_t(file), &raw, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// TransferSMBus starts a transfer with the selected device of an I2C adapter.
func (e Engine) TransferSMBus(
	file uint64, transfer uint32, command uint8, value uint16, tag uint64,
) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_i2c_transfer(
		e.raw, C.uint64_t(file), C.uint32_t(transfer), C.uint8_t(command), C.uint16_t(value),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// The kinds of an argument.
const (
	ArgumentInteger   = C.CHARON_ARGUMENT_INTEGER
	ArgumentRead      = C.CHARON_ARGUMENT_READ
	ArgumentWrite     = C.CHARON_ARGUMENT_WRITE
	ArgumentReadWrite = C.CHARON_ARGUMENT_READ_WRITE
)

// Argument is that of a command: a kind, CHARON_ARGUMENT_*, and a number or memory.
type Argument struct {
	Kind  uint32
	Value int32
	Data  []byte
}

// Fcntl starts a command that charon knows, without a number if value is nil.
func (e Engine) Fcntl(file uint64, command int32, value *int32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_fcntl(e.raw, C.uint64_t(file), C.int32_t(command), (*C.int32_t)(value),
		C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// UnsafeFcntl starts any command. The library copies the memory.
func (e Engine) UnsafeFcntl(file uint64, command int32, with Argument, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_unsafe_fcntl(e.raw, C.uint64_t(file), C.int32_t(command),
		C.uint32_t(with.Kind), C.int32_t(with.Value), (*C.uint8_t)(unsafe.SliceData(with.Data)),
		C.size_t(len(with.Data)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// UnsafeIoctl starts a request. The library copies the memory.
func (e Engine) UnsafeIoctl(file, request uint64, with Argument, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_unsafe_ioctl(e.raw, C.uint64_t(file), C.uint64_t(request),
		C.uint32_t(with.Kind), C.int32_t(with.Value), (*C.uint8_t)(unsafe.SliceData(with.Data)),
		C.size_t(len(with.Data)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// UnsafeUringCommand starts a command to a driver. The library copies the payload and the data.
func (e Engine) UnsafeUringCommand(
	file uint64, command uint32, payload, data []byte, tag uint64,
) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_unsafe_uring_command(e.raw, C.uint64_t(file), C.uint32_t(command),
		(*C.uint8_t)(unsafe.SliceData(payload)), C.size_t(len(payload)),
		(*C.uint8_t)(unsafe.SliceData(data)), C.size_t(len(data)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}
