package charon

import (
	"context"
	"errors"
	"io"
	"math"
	"net/netip"
	"strconv"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// Family is the kind of a socket address.
type Family uint32

// The families.
const (
	// Unnamed is a Unix-domain socket without a name.
	Unnamed Family = iota
	IPv4
	IPv6
	UnixPath
	// UnixAbstract is a name without a file, on Linux.
	UnixAbstract
	// VMSocket reaches a virtual machine, on Linux and macOS.
	VMSocket
)

// SocketKind is how a socket carries data.
type SocketKind uint32

// The kinds of sockets.
const (
	Stream SocketKind = iota + 1
	Datagram
	SequencedPacket
)

// SocketOptions are set on a new socket. Combine them with |.
type SocketOptions uint32

// The options of a new socket.
const (
	// NoDelay sends small amounts at once.
	NoDelay SocketOptions = 1 << iota
	KeepAlive
	Broadcast
	// ReuseAddress allows binding to an address that old connections still use.
	ReuseAddress
	// SharePort lets several sockets listen on one port. Not with ReuseAddress.
	SharePort
	IPv6Only
	// DualStack takes IPv4 on an IPv6 socket too. Not with IPv6Only.
	DualStack
)

// Direction is a direction of a connection.
type Direction uint32

// The directions.
const (
	Receiving Direction = iota + 1
	Sending
	BothDirections
)

// Readiness is what a file is ready for. Combine them with |.
type Readiness uint32

// What a file can be ready for.
const (
	ReadyToRead Readiness = 1 << iota
	ReadyPriority
	ReadyToWrite
	// ReadyError is only in results.
	ReadyError
	// ReadyHangUp tells that the other end hung up. Only in results.
	ReadyHangUp
)

// Address is the address of a socket. Set the fields that its family uses.
type Address struct {
	Family Family
	// IP is for IPv4 and IPv6. The zone, if any, is the number of the interface.
	IP netip.Addr
	// Port is for IPv4, IPv6 and VMSocket.
	Port uint32
	// Name is for UnixPath and UnixAbstract.
	Name string
	// CID is for VMSocket: the context identifier of the machine.
	CID uint32
}

// IPAddress is the address of an IP socket.
func IPAddress(address netip.AddrPort) Address {
	family := IPv6
	if address.Addr().Is4() {
		family = IPv4
	}
	return Address{Family: family, IP: address.Addr(), Port: uint32(address.Port())}
}

func (a Address) native() (ffi.Address, error) {
	native := ffi.Address{Family: uint32(a.Family), Port: a.Port}
	invalid := &Error{Kind: InvalidInput}
	switch a.Family {
	case IPv4, IPv6:
		if a.IP.Is4() != (a.Family == IPv4) || !a.IP.IsValid() {
			return native, invalid
		}
		if zone := a.IP.Zone(); zone != "" {
			number, err := strconv.ParseUint(zone, 10, 32)
			if err != nil {
				return native, invalid
			}
			native.Number = uint32(number)
		}
		native.Bytes = a.IP.AsSlice()
	case UnixPath, UnixAbstract:
		native.Bytes = []byte(a.Name)
	case VMSocket:
		native.Number = a.CID
	case Unnamed:
		return native, invalid
	}
	return native, nil
}

func address(native ffi.Address) Address {
	found := Address{Family: Family(native.Family), Port: native.Port}
	switch found.Family {
	case IPv4, IPv6:
		// The library gives as many bytes as the family has.
		found.IP, _ = netip.AddrFromSlice(native.Bytes)
		if native.Number != 0 {
			found.IP = found.IP.WithZone(strconv.FormatUint(uint64(native.Number), 10))
		}
	case UnixPath, UnixAbstract:
		found.Name = string(native.Bytes)
	case VMSocket:
		found.CID = native.Number
	case Unnamed:
	}
	return found
}

// Socket is a File that is a socket.
type Socket struct {
	*File
}

// open runs an operation that gives a file. If the context ends first, it closes the file.
func (e *Engine) open(ctx context.Context, submit submission) (*File, error) {
	done, err := e.run(ctx, submit)
	if done.Value == 0 {
		return nil, err
	}
	file := &File{engine: e, number: done.Value}
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// Socket creates a socket for addresses of a family.
//
// The settings, of which each may occur once, are set before anything else can use the socket. If one
// fails, there is no socket.
func (e *Engine) Socket(ctx context.Context, family Family, kind SocketKind, options SocketOptions, settings ...Setting) (*Socket, error) {
	raw := make([]ffi.SocketOption, len(settings))
	for i, setting := range settings {
		raw[i] = setting.raw
	}
	file, err := e.open(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		if len(raw) == 0 {
			return native.Socket(uint32(family), uint32(kind), uint32(options), tag)
		}
		return native.SocketWithOptions(uint32(family), uint32(kind), uint32(options), raw, tag)
	})
	if err != nil {
		return nil, err
	}
	return &Socket{file}, nil
}

// Bind gives the socket its own address. Port 0 takes a free one, which LocalAddress tells.
func (s *Socket) Bind(ctx context.Context, address Address) error {
	native, err := address.native()
	if err != nil {
		return err
	}
	return s.engine.do(ctx, func(engine ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return engine.Bind(s.number, native, tag)
	})
}

// Listen lets the socket take connections, of which at most backlog wait. The socket must have no
// other operation, and takes none until Listen returns: Busy.
func (s *Socket) Listen(ctx context.Context, backlog int) error {
	if backlog < 0 || backlog > math.MaxInt32 {
		return &Error{Kind: InvalidInput}
	}
	return s.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Listen(s.number, uint32(backlog), tag) // #nosec G115 -- checked above.
	})
}

// Accept takes a connection.
func (s *Socket) Accept(ctx context.Context) (*Socket, error) {
	file, err := s.engine.open(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Accept(s.number, tag)
	})
	if err != nil {
		return nil, err
	}
	return &Socket{file}, nil
}

// Connect connects the socket. Close the socket after an error: its state is unknown. UnixPath
// needs the quirk UnixPathConnectMayBlock.
func (s *Socket) Connect(ctx context.Context, address Address) error {
	native, err := address.native()
	if err != nil {
		return err
	}
	return s.engine.do(ctx, func(engine ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return engine.Connect(s.number, native, tag)
	})
}

// Receive receives up to len(p) bytes. On a stream it returns io.EOF when the peer ended sending.
// An empty datagram gives 0 and io.EOF too.
func (s *Socket) Receive(ctx context.Context, p []byte) (int, error) {
	done, err := s.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Receive(s.number, len(p), tag)
	})
	n := copy(p, done.Data)
	if err == nil && n == 0 && len(p) != 0 {
		err = io.EOF
	}
	return n, err
}

// Send sends p, and returns io.ErrShortWrite if only a part went out. macOS refuses it: use Write.
func (s *Socket) Send(ctx context.Context, p []byte) (int, error) {
	return s.sent(ctx, p, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Send(s.number, p, tag)
	})
}

// SendZeroCopy is Send, but the kernel reads the library's copy in place, and this returns once it
// has let go of that. It needs io_uring, or QuirkCopyZeroCopySend, which allows an ordinary send.
func (s *Socket) SendZeroCopy(ctx context.Context, p []byte) (int, error) {
	return s.sent(ctx, p, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SendZeroCopy(s.number, p, tag)
	})
}

func (s *Socket) sent(ctx context.Context, p []byte, submit submission) (int, error) {
	done, err := s.engine.run(ctx, submit)
	n := int(done.Transferred)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// Shutdown ends one or both directions of the connection.
func (s *Socket) Shutdown(ctx context.Context, direction Direction) error {
	return s.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.EndConnection(s.number, uint32(direction), tag)
	})
}

// LocalAddress is the address of the socket.
func (s *Socket) LocalAddress() (Address, error) { return s.address(false) }

// PeerAddress is the address of the peer. NotConnected means that there is none.
func (s *Socket) PeerAddress() (Address, error) { return s.address(true) }

func (s *Socket) address(peer bool) (Address, error) {
	var found ffi.Address
	err := s.engine.use(func(native ffi.Engine) (status ffi.Status) {
		found, status = native.SocketAddress(s.number, peer)
		return status
	})
	if err != nil {
		return Address{}, err
	}
	return address(found), nil
}

// Poll waits until a socket, pipe or device is ready for one of interest, and returns what holds.
func (f *File) Poll(ctx context.Context, interest Readiness) (Readiness, error) {
	done, err := f.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Poll(f.number, uint32(interest), tag)
	})
	return Readiness(done.Value), err // #nosec G115 -- five bits.
}
