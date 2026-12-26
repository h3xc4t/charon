package ffi

// #include "charon.h"
import "C"

import (
	"runtime"
	"unsafe"
)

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

// SocketOption is an option of a new socket. Name is nil for one that has only a number.
type SocketOption struct {
	Option uint32
	Value  uint64
	Name   []byte
}

// SocketWithOptions starts to create a socket. The library copies the options before this returns.
func (e Engine) SocketWithOptions(family, kind, flags uint32, options []SocketOption, tag uint64) (uint64, Status) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	list := make([]C.charon_socket_option, len(options))
	for i, option := range options {
		list[i].option = C.uint32_t(option.Option)
		list[i].value = C.uint64_t(option.Value)
		if option.Name != nil {
			// An empty name still needs an address, by which the library tells it from none.
			name := append(option.Name[:len(option.Name):len(option.Name)], 0)
			pinner.Pin(unsafe.SliceData(name))
			list[i].bytes = (*C.uint8_t)(unsafe.SliceData(name))
			list[i].len = C.size_t(len(option.Name))
		}
	}
	var operation C.uint64_t
	started := C.charon_socket_with_options(e.raw, C.uint32_t(family), C.uint32_t(kind), C.uint32_t(flags),
		unsafe.SliceData(list), C.size_t(len(list)), C.uint64_t(tag), &operation)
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

// AcceptStream starts to take connections.
func (e Engine) AcceptStream(socket uint64, credit uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_accept_stream(e.raw, C.uint64_t(socket), C.uint32_t(credit), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// ReceiveStream starts to receive until the peer ends.
func (e Engine) ReceiveStream(socket uint64, credit uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_receive_stream(e.raw, C.uint64_t(socket), C.uint32_t(credit), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// ReadStream starts to read a pipe or a device until its end.
func (e Engine) ReadStream(file uint64, credit uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_read_stream(e.raw, C.uint64_t(file), C.uint32_t(credit), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// StreamCredit lets a stream give more items.
func (e Engine) StreamCredit(operation uint64, items uint32) Status {
	return status(C.charon_stream_credit(e.raw, C.uint64_t(operation), C.uint32_t(items)))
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

// SendZeroCopy is Send without the copy of the kernel.
func (e Engine) SendZeroCopy(socket uint64, data []byte, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_send_zero_copy(e.raw, C.uint64_t(socket), (*C.uint8_t)(unsafe.SliceData(data)),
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
	return address(&raw), asked
}

func address(raw *C.charon_address) Address {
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
	}
}

func addresses(completion *C.charon_completion) []Address {
	var found []Address
	for {
		var raw C.charon_address
		if status(C.charon_completion_address(completion, C.size_t(len(found)), &raw)).Kind != 0 {
			return found
		}
		found = append(found, address(&raw))
	}
}

// SendTo starts to send a datagram. Without an address it goes to the peer.
func (e Engine) SendTo(socket uint64, data []byte, to *Address, tag uint64) (uint64, Status) {
	var raw C.charon_address
	var target *C.charon_address
	if to != nil {
		raw = to.native()
		target = &raw
	}
	var operation C.uint64_t
	started := C.charon_send_to(e.raw, C.uint64_t(socket), (*C.uint8_t)(unsafe.SliceData(data)),
		C.size_t(len(data)), target, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// SendToZeroCopy is SendTo without the copy of the kernel.
func (e Engine) SendToZeroCopy(socket uint64, data []byte, to *Address, tag uint64) (uint64, Status) {
	var raw C.charon_address
	var target *C.charon_address
	if to != nil {
		raw = to.native()
		target = &raw
	}
	var operation C.uint64_t
	started := C.charon_send_to_zero_copy(e.raw, C.uint64_t(socket), (*C.uint8_t)(unsafe.SliceData(data)),
		C.size_t(len(data)), target, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// SendDetails is the record charon_send_details. Source is nil for none.
type SendDetails struct {
	TransmitTime                         uint64
	Flags, SegmentSize, NetworkInterface uint32
	Source                               *Address
}

// SendMessage is SendTo with details.
func (e Engine) SendMessage(socket uint64, data []byte, to *Address, details SendDetails, tag uint64) (uint64, Status) {
	var raw C.charon_address
	var target *C.charon_address
	if to != nil {
		raw = to.native()
		target = &raw
	}
	how := C.charon_send_details{
		transmit_time:     C.uint64_t(details.TransmitTime),
		flags:             C.uint32_t(details.Flags),
		segment_size:      C.uint32_t(details.SegmentSize),
		network_interface: C.uint32_t(details.NetworkInterface),
	}
	if details.Source != nil {
		how.source = details.Source.native()
	}
	var operation C.uint64_t
	started := C.charon_send_message(e.raw, C.uint64_t(socket), (*C.uint8_t)(unsafe.SliceData(data)),
		C.size_t(len(data)), target, &how, C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// ReceiveTransmitReport starts to wait for the time at which a datagram was sent.
func (e Engine) ReceiveTransmitReport(socket, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_receive_transmit_report(e.raw, C.uint64_t(socket), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Datagram is the record charon_datagram.
type Datagram struct {
	Timestamp                                         uint64
	Known, HopLimit, TrafficClass                     uint32
	SegmentSize, Interface, TransmitID, TransmitStage uint32
	Destination                                       Address
}

// datagram is nil for another operation.
func datagram(completion *C.charon_completion) *Datagram {
	var raw C.charon_datagram
	if completion.carries != C.CHARON_CARRIES_DATAGRAM || C.charon_completion_datagram(completion, &raw).kind != 0 {
		return nil
	}
	return &Datagram{
		Timestamp:     uint64(raw.timestamp),
		Known:         uint32(raw.known),
		HopLimit:      uint32(raw.hop_limit),
		TrafficClass:  uint32(raw.traffic_class),
		SegmentSize:   uint32(raw.segment_size),
		Interface:     uint32(raw.network_interface),
		TransmitID:    uint32(raw.transmit_id),
		TransmitStage: uint32(raw.transmit_stage),
		Destination:   address(&raw.destination),
	}
}

// ReceiveFrom starts to receive a datagram.
func (e Engine) ReceiveFrom(socket uint64, size int, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_receive_from(e.raw, C.uint64_t(socket), C.size_t(size), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// SendFiles starts to send copies of open files and a byte.
func (e Engine) SendFiles(socket uint64, marker byte, files []uint64, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_send_files(e.raw, C.uint64_t(socket), C.uint8_t(marker), (*C.uint64_t)(unsafe.SliceData(files)), C.size_t(len(files)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// ReceiveFiles starts to receive a byte and the files that were sent with it.
func (e Engine) ReceiveFiles(socket uint64, most int, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_receive_files(e.raw, C.uint64_t(socket), C.size_t(most), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

func received(raw *C.charon_completion) []uint64 {
	if raw.carries != C.CHARON_CARRIES_FILES {
		return nil
	}
	files := make([]uint64, raw.second)
	for i := range files {
		C.charon_completion_file(raw, C.size_t(i), (*C.uint64_t)(&files[i]))
	}
	return files
}

// SetOptionName starts to change an option of a socket whose value is a name.
func (e Engine) SetOptionName(socket uint64, option uint32, name string, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_set_option_name(e.raw, C.uint64_t(socket), C.uint32_t(option),
		(*C.uint8_t)(unsafe.StringData(name)), C.size_t(len(name)), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// SetOption starts to change an option of a socket.
func (e Engine) SetOption(socket uint64, option uint32, value, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_set_option(e.raw, C.uint64_t(socket), C.uint32_t(option), C.uint64_t(value), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}

// Resolve starts to find the addresses of a host.
func (e Engine) Resolve(host string, port uint16, family uint32, tag uint64) (uint64, Status) {
	var operation C.uint64_t
	started := C.charon_resolve(e.raw, (*C.uint8_t)(unsafe.StringData(host)), C.size_t(len(host)),
		C.uint32_t(port), C.uint32_t(family), C.uint64_t(tag), &operation)
	return uint64(operation), status(started)
}
