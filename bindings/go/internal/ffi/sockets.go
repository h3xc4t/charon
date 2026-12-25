package ffi

// #include "charon.h"
import "C"

import "unsafe"

// Address is the record charon_address. Bytes are those that its family uses.
type Address struct {
	Family, Port, Number, Flow uint32
	Bytes                      []byte
}

// MaxName is the most bytes of a path or a name.
const MaxName = len(C.charon_address{}.bytes)

// native drops bytes that do not fit, but not their number, so that the library refuses them.
func (a Address) native() C.charon_address {
	raw := C.charon_address{
		family: C.uint32_t(a.Family),
		port:   C.uint32_t(a.Port),
		number: C.uint32_t(a.Number),
		flow:   C.uint32_t(a.Flow),
		len:    C.uint32_t(min(len(a.Bytes), MaxName+1)), // #nosec G115 -- small.
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&raw.bytes[0])), MaxName), a.Bytes)
	return raw
}

// Socket starts to create a socket.
func (e Engine) Socket(family, kind, options uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_socket(e.raw, C.uint32_t(family), C.uint32_t(kind), C.uint32_t(options), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Bind starts to give a socket its address.
func (e Engine) Bind(socket uint64, address Address, tag uint64) (uint64, Status) {
	raw := address.native()
	var operation C.uint64_t
	started := C.charon_bind(e.raw, C.uint64_t(socket), &raw, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Listen starts to let a socket take connections.
func (e Engine) Listen(socket uint64, backlog uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_listen(e.raw, C.uint64_t(socket), C.uint32_t(backlog), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Accept starts to take a connection.
func (e Engine) Accept(socket, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_accept(e.raw, C.uint64_t(socket), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Connect starts to connect a socket.
func (e Engine) Connect(socket uint64, address Address, tag uint64) (uint64, Status) {
	raw := address.native()
	var operation C.uint64_t
	started := C.charon_connect(e.raw, C.uint64_t(socket), &raw, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Receive starts to receive.
func (e Engine) Receive(socket uint64, size int, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_receive(e.raw, C.uint64_t(socket), C.size_t(size), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Send starts to send. The bytes are copied before it returns.
func (e Engine) Send(socket uint64, data []byte, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_send(e.raw, C.uint64_t(socket), (*C.uint8_t)(unsafe.SliceData(data)),
		C.size_t(len(data)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// EndConnection starts to end one or both directions of a connection.
func (e Engine) EndConnection(socket uint64, how uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_shutdown(e.raw, C.uint64_t(socket), C.uint32_t(how), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Poll starts to wait until a file is ready.
func (e Engine) Poll(file uint64, interest uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_poll(e.raw, C.uint64_t(file), C.uint32_t(interest), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// SocketAddress is the address of a socket or of its peer.
func (e Engine) SocketAddress(socket uint64, peer bool) (Address, Status) {
	var raw C.charon_address
	var other C.uint32_t
	if peer {
		other = 1
	}
	asked := status(C.charon_socket_address(e.raw, C.uint64_t(socket), other, &raw))
	size := int(raw.len)
	switch raw.family {
	case C.CHARON_ADDRESS_IPV4:
		size = 4
	case C.CHARON_ADDRESS_IPV6:
		size = 16
	}
	bytes := unsafe.Slice((*byte)(unsafe.Pointer(&raw.bytes[0])), MaxName)
	return Address{
		Family: uint32(raw.family),
		Port:   uint32(raw.port),
		Number: uint32(raw.number),
		Flow:   uint32(raw.flow),
		Bytes:  append([]byte(nil), bytes[:min(size, MaxName)]...),
	}, asked
}
