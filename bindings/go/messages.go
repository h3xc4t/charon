package charon

import (
	"context"
	"errors"
	"math"
	"net/netip"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// StreamOption is an option of a stream socket that has a number.
type StreamOption uint32

// The options of a stream socket.
const (
	// OptionNoDelay sends small amounts at once: 0 or 1.
	OptionNoDelay StreamOption = iota + 1
	// OptionKeepAlive probes an idle connection: 0 or 1.
	OptionKeepAlive
	// OptionLinger with 0 makes closing reset the connection, and LingerOff undoes that. Other
	// values are refused.
	OptionLinger
	OptionReceiveBuffer
	OptionSendBuffer
	// OptionTTL is the time to live of IPv4 packets.
	OptionTTL
	// OptionHopLimit is the hop limit of IPv6 packets.
	OptionHopLimit
	// OptionTypeOfService is of IPv4 packets.
	OptionTypeOfService
	// OptionTrafficClass is of IPv6 packets.
	OptionTrafficClass
)

// LingerOff lets the system send what is left after closing.
const LingerOff uint64 = math.MaxUint64

// SetOption changes an option of an IPv4 or IPv6 stream socket.
func (s *Socket) SetOption(ctx context.Context, option StreamOption, value uint64) error {
	return s.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SetOption(s.number, uint32(option), value, tag)
	})
}

// SendTo sends p as one datagram.
func (s *Socket) SendTo(ctx context.Context, p []byte, to netip.AddrPort) error {
	native, err := IPAddress(to).native()
	if err != nil {
		return err
	}
	return s.engine.do(ctx, func(engine ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return engine.SendTo(s.number, p, &native, tag)
	})
}

// SendDatagram sends p as one datagram to the peer of a connected socket.
func (s *Socket) SendDatagram(ctx context.Context, p []byte) error {
	return s.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SendTo(s.number, p, nil, tag)
	})
}

// SendToZeroCopy is SendTo without the copy of the kernel, as for SendZeroCopy.
func (s *Socket) SendToZeroCopy(ctx context.Context, p []byte, to netip.AddrPort) error {
	native, err := IPAddress(to).native()
	if err != nil {
		return err
	}
	return s.engine.do(ctx, func(engine ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return engine.SendToZeroCopy(s.number, p, &native, tag)
	})
}

// SendDatagramZeroCopy is SendDatagram without the copy of the kernel, as for SendZeroCopy.
func (s *Socket) SendDatagramZeroCopy(ctx context.Context, p []byte) error {
	return s.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SendToZeroCopy(s.number, p, nil, tag)
	})
}

// Received is a datagram.
type Received struct {
	// Len is its number of bytes.
	Len int
	// From is the sender. It is not valid if the system did not tell.
	From netip.AddrPort
	// Truncated tells that the datagram was longer. The rest is gone.
	Truncated bool
}

// ReceiveFrom receives one datagram into p, which is not empty.
func (s *Socket) ReceiveFrom(ctx context.Context, p []byte) (Received, error) {
	done, err := s.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReceiveFrom(s.number, len(p), tag)
	})
	received := Received{Len: copy(p, done.Data), Truncated: done.Value != 0}
	if len(done.Addresses) != 0 {
		received.From = addrPort(done.Addresses[0])
	}
	return received, err
}

func addrPort(native ffi.Address) netip.AddrPort {
	found := address(native)
	return netip.AddrPortFrom(found.IP, uint16(found.Port)) // #nosec G115 -- the port of an IP address.
}

// Resolve finds up to 16 addresses of a host, of IPv4, IPv6 or Unnamed for both. Each gets the
// port. Except on Windows it needs the quirk QuirkDNSMayBlock: a lookup that runs cannot be canceled.
func (e *Engine) Resolve(ctx context.Context, host string, port uint16, family Family) ([]netip.AddrPort, error) {
	done, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Resolve(host, port, uint32(family), tag)
	})
	if err != nil {
		return nil, err
	}
	found := make([]netip.AddrPort, len(done.Addresses))
	for i, one := range done.Addresses {
		found[i] = addrPort(one)
	}
	return found, nil
}

// Pipe creates a pipe. Close both ends. On Windows reading and writing them needs the quirk
// QuirkPoolMayWait.
func (e *Engine) Pipe(ctx context.Context) (reader, writer *File, err error) {
	done, err := e.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Pipe(tag)
	})
	if done.Value == 0 {
		return nil, nil, err
	}
	reader, writer = &File{engine: e, number: done.Value}, &File{engine: e, number: done.Second}
	if err != nil {
		return nil, nil, errors.Join(err, reader.Close(), writer.Close())
	}
	return reader, writer, nil
}

// Splice moves up to size bytes from another file of the same engine inside the system, and returns
// how many. One of the two is a pipe, whose offset is CurrentPosition. It waits while the input is
// empty or the output is full. 0 is the end of the input. Linux only.
func (f *File) Splice(ctx context.Context, offset int64, from *File, fromOffset int64, size uint32) (int, error) {
	return f.move(ctx, offset, from, fromOffset, func(native ffi.Engine, to, start, tag uint64) (uint64, ffi.Status) {
		return native.Splice(from.number, start, f.number, to, size, tag)
	})
}

// Transfer moves up to size bytes from another file of the same engine, by the best way that the
// system has. Each of the two is a file, a pipe, a stream socket or a device. If the system cannot
// move the bytes itself, they go through a buffer of the engine, at most 16 KiB of them at a time.
// A file needs an offset and must not be open for direct I/O. That of a pipe, a socket or a device
// is CurrentPosition. It returns how many were moved; 0 is the end of the input. If it is canceled
// or fails, bytes that it took from a pipe, a socket or a device can be lost.
func (f *File) Transfer(ctx context.Context, offset int64, from *File, fromOffset int64, size uint32) (int, error) {
	return f.move(ctx, offset, from, fromOffset, func(native ffi.Engine, to, start, tag uint64) (uint64, ffi.Status) {
		return native.Transfer(from.number, start, f.number, to, size, tag)
	})
}

// Tee copies up to size bytes from one pipe to this one. They stay in the first. Otherwise it is
// like Splice.
func (f *File) Tee(ctx context.Context, from *File, size uint32) (int, error) {
	return f.move(ctx, CurrentPosition, from, CurrentPosition, func(native ffi.Engine, _, _, tag uint64) (uint64, ffi.Status) {
		return native.Tee(from.number, f.number, size, tag)
	})
}
