package charon

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"time"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// StreamOption is an option of a stream socket that has a number.
type StreamOption uint32

// The options of a stream socket.
const (
	// OptionNoDelay sends small amounts at once: 0 or 1.
	OptionNoDelay StreamOption = 1
	// OptionKeepAlive probes an idle connection: 0 or 1.
	OptionKeepAlive StreamOption = 2
	// OptionLinger with 0 makes closing reset the connection, and LingerOff undoes that. Other
	// values are refused.
	OptionLinger StreamOption = 3
	// OptionReceiveBuffer is the size of the buffer for receiving.
	OptionReceiveBuffer StreamOption = 4
	// OptionSendBuffer is the size of the buffer for sending.
	OptionSendBuffer StreamOption = 5
	// OptionTTL is the time to live of IPv4 packets.
	OptionTTL StreamOption = 6
	// OptionHopLimit is the hop limit of IPv6 packets.
	OptionHopLimit StreamOption = 7
	// OptionTypeOfService is of IPv4 packets.
	OptionTypeOfService StreamOption = 8
	// OptionTrafficClass is of IPv6 packets.
	OptionTrafficClass StreamOption = 9
	// OptionNotSentLow: the unsent bytes below which the socket is ready to write. Linux and
	// Apple systems.
	OptionNotSentLow StreamOption = 10
	// OptionReceiveLow: the bytes that make the socket ready to read, at least 1. Not on
	// Windows.
	OptionReceiveLow StreamOption = 11
	// OptionMaxSegment: the largest segment in bytes, at least 1. Not on Windows. Apple systems
	// want a connected socket.
	OptionMaxSegment StreamOption = 12
	// OptionAckFrequency: the segments received before an acknowledgement. Windows, where version 11 takes only 1.
	OptionAckFrequency StreamOption = 13
	// OptionKeepAliveTimes: probe an idle connection: the milliseconds before the first probe,
	// shifted left by 32 bits, plus those between probes. Windows.
	OptionKeepAliveTimes StreamOption = 14
	// OptionBusyPoll: the nanoseconds for which a receive polls the queue of the device. Linux.
	OptionBusyPoll StreamOption = 15
	// OptionPreferBusyPoll: prefer polling to interrupts: 0 or 1. Linux.
	OptionPreferBusyPoll StreamOption = 16
	// OptionBusyPollBudget: the packets of one poll. Linux.
	OptionBusyPollBudget StreamOption = 17
	// OptionMaxPacingRate: the highest rate for sending in bytes per second, where 0xffffffff
	// is no limit. Linux.
	OptionMaxPacingRate StreamOption = 18
	// OptionMark: the mark for routing. Linux.
	OptionMark StreamOption = 19
	// OptionPriority: the priority in queues. Linux.
	OptionPriority StreamOption = 20
	// OptionQuickAck: acknowledge at once: 0 or 1. The system may turn it off again. Linux.
	OptionQuickAck StreamOption = 21
	// OptionUserTimeout: the nanoseconds for which sent data may stay unacknowledged. 0
	// restores the default. Linux.
	OptionUserTimeout StreamOption = 22
	// OptionThinLinearTimeouts: retransmit thin streams at a constant interval: 0 or 1. Linux.
	OptionThinLinearTimeouts StreamOption = 23
	// OptionCork: hold back partial segments: 0 or 1. 0 sends them. Linux.
	OptionCork StreamOption = 24
	// OptionNoPush: hold back partial segments: 0 or 1. Apple systems.
	OptionNoPush StreamOption = 25
	// OptionConnectTimeout: the nanoseconds after which connecting fails, in whole seconds. 0
	// restores the default. Apple systems.
	OptionConnectTimeout StreamOption = 26
	// OptionServiceType: what the traffic is for, a number of the constants Service. Apple
	// systems.
	OptionServiceType StreamOption = 27
	// OptionUserCookie: a number that the firewall can match. FreeBSD.
	OptionUserCookie StreamOption = 28
	// OptionVsockBuffer: the size of the buffer of a VM socket. Linux.
	OptionVsockBuffer StreamOption = 29
	// OptionVsockBufferMin: the smallest buffer of a VM socket. Linux.
	OptionVsockBufferMin StreamOption = 30
	// OptionVsockBufferMax: the largest buffer of a VM socket. Linux.
	OptionVsockBufferMax StreamOption = 31
	// OptionVsockConnectTimeout: the nanoseconds for which connecting a VM socket waits. 0
	// restores the default. Linux.
	OptionVsockConnectTimeout StreamOption = 32

	// The rest is only for a new socket, as a Setting.

	// OptionKeepAliveIdle: the nanoseconds before the first probe of an idle connection, rounded up
	// to a second. It turns probes on, as do the next two.
	OptionKeepAliveIdle StreamOption = 33
	// OptionKeepAliveInterval: the nanoseconds between probes, rounded up to a second.
	OptionKeepAliveInterval StreamOption = 34
	// OptionKeepAliveCount: the probes without an answer that end a connection, at least 1.
	OptionKeepAliveCount StreamOption = 35
	// OptionFastOpen: send data with the first packet of a connection: 0 or 1.
	OptionFastOpen StreamOption = 36
	// OptionSegmentSize: the bytes of each datagram that the system cuts a larger send into, from 1
	// to 65535. Linux.
	OptionSegmentSize StreamOption = 37
	// OptionMulticastLoop: give this machine its own IPv4 multicast datagrams: 0 or 1.
	OptionMulticastLoop StreamOption = 38
	// OptionMulticastLoopIPv6: give this machine its own IPv6 multicast datagrams: 0 or 1.
	OptionMulticastLoopIPv6 StreamOption = 39
	// OptionMulticastTTL: the TTL of IPv4 multicast datagrams, up to 255.
	OptionMulticastTTL StreamOption = 40
	// OptionMulticastHops: the hop limit of IPv6 multicast datagrams, up to 255.
	OptionMulticastHops StreamOption = 41
	// OptionMulticastInterface: the interface that sends IPv4 multicast datagrams, as one of its
	// addresses: 0x7f000001 is 127.0.0.1.
	OptionMulticastInterface StreamOption = 42
	// OptionMulticastInterfaceIPv6: the interface that sends IPv6 multicast datagrams, as its
	// index.
	OptionMulticastInterfaceIPv6 StreamOption = 43
	// OptionDeferAccept: the nanoseconds for which a connection waits for data before it is
	// accepted, rounded up to a second. Linux, FreeBSD and DragonFly, of which only Linux uses the
	// time.
	OptionDeferAccept StreamOption = 44
	// OptionFreeBind: allow binding to an address that this machine does not have: 0 or 1. Some
	// Unix systems.
	OptionFreeBind StreamOption = 45
	// OptionTransparent: take connections for addresses of others: 0 or 1. Some Unix systems, with
	// a privilege.
	OptionTransparent StreamOption = 46
	// OptionTCPTimestamps: use the timestamps of TCP: 0 or 1. Windows.
	OptionTCPTimestamps StreamOption = 47
	// OptionProcessor: the processor that handles the connection: its number, plus its group
	// shifted left by 32 bits, plus the NUMA node shifted left by 16 bits. Windows.
	OptionProcessor StreamOption = 48
	// OptionFailOnICMPError: end a connection attempt at the first ICMP error: 0 or 1. Windows.
	OptionFailOnICMPError StreamOption = 49
	// OptionRandomPort: take a random free port: 0 or 1. Windows and Apple systems.
	OptionRandomPort StreamOption = 50
	// OptionReuseUnicastPort: take the local port as late as possible, so that connections can
	// share it: 0 or 1. Windows.
	OptionReuseUnicastPort StreamOption = 51
	// OptionPortScalability: take free ports for each local address and not for all of them: 0 or
	// 1. Windows.
	OptionPortScalability StreamOption = 52
	// OptionIncomingCPU: prefer this socket, among those that share its port, for packets that this
	// processor received. Linux.
	OptionIncomingCPU StreamOption = 53
	// OptionRoutingTable: the routing table. FreeBSD.
	OptionRoutingTable StreamOption = 54
	// OptionBoundInterface: use only the interface with this index. Apple systems.
	OptionBoundInterface StreamOption = 55
	// OptionShareWithUser: let other processes of the same user share the port: 0 or 1. Apple
	// systems.
	OptionShareWithUser StreamOption = 56
	// OptionCoalesce: give several datagrams of one sender at once: 0 or 1. The segment size of the
	// details then divides them. Linux.
	OptionCoalesce StreamOption = 57
	// OptionReportHopLimit: report the TTL or the hop limit of each datagram: 0 or 1.
	OptionReportHopLimit StreamOption = 58
	// OptionReportTrafficClass: report the type of service or the traffic class of each datagram: 0
	// or 1.
	OptionReportTrafficClass StreamOption = 59
	// OptionReportTimestamp: report when the system received each datagram: 0 or 1.
	OptionReportTimestamp StreamOption = 60
	// OptionReportDestination: report the address and the interface where each datagram arrived: 0
	// or 1. Unix systems.
	OptionReportDestination StreamOption = 61
	// OptionTransmitReports: report when each datagram was sent: 0 or 1. Linux.
	OptionTransmitReports StreamOption = 62
	// OptionTransmitClock: take a time to send with each datagram: 1 for the time of day, 2 for the
	// monotonic clock, 3 for the time since the start of the machine or 4 for TAI, plus 16 if it is
	// the latest time, and 32 to report a missed one as an error of the socket. Linux.
	OptionTransmitClock StreamOption = 63
)

// The values of OptionServiceType.
const (
	// ServiceBestEffort: ordinary traffic, the default.
	ServiceBestEffort uint64 = 0
	// ServiceBackground: transfers that nobody waits for.
	ServiceBackground uint64 = 1
	// ServiceSignaling: call signalling.
	ServiceSignaling uint64 = 2
	// ServiceInteractiveVideo: video of a call.
	ServiceInteractiveVideo uint64 = 3
	// ServiceInteractiveVoice: voice of a call.
	ServiceInteractiveVoice uint64 = 4
	// ServiceResponsiveMedia: audio and video that reacts to the user.
	ServiceResponsiveMedia uint64 = 5
	// ServiceStreamingMedia: audio and video that is streamed ahead.
	ServiceStreamingMedia uint64 = 6
	// ServiceManagement: operation and management of networks.
	ServiceManagement uint64 = 7
	// ServiceResponsiveData: data that a user waits for.
	ServiceResponsiveData uint64 = 8
)

// NameOption is an option of a stream socket whose value is a name.
type NameOption uint32

// The options that have names.
const (
	// NameCongestion is the algorithm for congestion control. Linux and FreeBSD.
	NameCongestion NameOption = 1
	// NameTCPStack is the TCP stack. FreeBSD.
	NameTCPStack NameOption = 2
	// NameDevice: the name of the only network interface to use, up to 15 bytes. Linux, for a new
	// socket only.
	NameDevice NameOption = 3
)

// LingerOff lets the system send what is left after closing.
const LingerOff uint64 = math.MaxUint64

// Setting is an option of a new socket.
type Setting struct{ raw ffi.SocketOption }

// WithOption is a setting whose value is a number.
func WithOption(option StreamOption, value uint64) Setting {
	return Setting{ffi.SocketOption{Option: uint32(option), Value: value}}
}

// WithName is a setting whose value is a name.
func WithName(option NameOption, name string) Setting {
	return Setting{ffi.SocketOption{Option: uint32(option), Name: append([]byte{}, name...)}}
}

const multicastGroup = 4

// WithMulticastGroup is a setting that joins a multicast group. iface is 0 for an interface that
// the system takes, else for IPv4 an address of it as a number, 0x7f000001 for 127.0.0.1, and for
// IPv6 its index.
func WithMulticastGroup(group netip.Addr, iface uint32) Setting {
	name := append([]byte{}, group.AsSlice()...)
	return Setting{ffi.SocketOption{Option: multicastGroup, Value: uint64(iface), Name: name}}
}

// SetOptionName changes an option of an IPv4 or IPv6 stream socket whose value is a name.
func (s *Socket) SetOptionName(ctx context.Context, option NameOption, name string) error {
	return s.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SetOptionName(s.number, uint32(option), name, tag)
	})
}

// SetOption changes an option of a stream socket. The error is Unsupported for one that this
// system does not have.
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

// SendDetails tells how to send a datagram. A system without one of them refuses it.
type SendDetails struct {
	// Source is the address of this machine to send from. The zero value leaves it to the system.
	// On FreeBSD the socket must be bound to a port of the unspecified address.
	Source netip.Addr
	// Interface is the index of the interface to use, or 0. For IPv4 not on FreeBSD.
	Interface uint32
	// SegmentSize is not 0 if the system cuts the data into datagrams of this size. Linux.
	SegmentSize uint16
	// TransmitTime is when to send it, in nanoseconds of the clock that OptionTransmitClock chose, or
	// 0. Linux.
	TransmitTime uint64
	// ZeroCopy sends without the copy of the kernel, as for SendZeroCopy.
	ZeroCopy bool
}

// SendMessage sends p as one datagram with details. If to is not valid, it goes to the peer.
func (s *Socket) SendMessage(ctx context.Context, p []byte, to netip.AddrPort, details SendDetails) error {
	how := ffi.SendDetails{
		TransmitTime:     details.TransmitTime,
		SegmentSize:      uint32(details.SegmentSize),
		NetworkInterface: details.Interface,
	}
	if details.ZeroCopy {
		how.Flags = 1
	}
	if details.Source.IsValid() {
		source, err := IPAddress(netip.AddrPortFrom(details.Source, 0)).native()
		if err != nil {
			return err
		}
		how.Source = &source
	}
	var target *ffi.Address
	if to.IsValid() {
		native, err := IPAddress(to).native()
		if err != nil {
			return err
		}
		target = &native
	}
	return s.engine.do(ctx, func(engine ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return engine.SendMessage(s.number, p, target, how, tag)
	})
}

// TransmitStage is where the system took the time of a send.
type TransmitStage uint32

// The stages of a send.
const (
	// TransmitScheduled: it entered the packet scheduler.
	TransmitScheduled TransmitStage = 1
	// TransmitSent: the driver of the device got it.
	TransmitSent TransmitStage = 2
	// TransmitAcknowledged: the peer acknowledged it. TCP.
	TransmitAcknowledged TransmitStage = 3
)

// TransmitReport tells when a datagram was sent.
type TransmitReport struct {
	// ID counts the sends of the socket from 0 on.
	ID uint32
	// Stage is where the time was taken, or 0 if this was an error of the socket instead.
	Stage TransmitStage
	// Time is that time.
	Time time.Time
}

// ReceiveTransmitReport waits for the time at which a datagram was sent, which OptionTransmitReports
// turns on. Linux.
func (s *Socket) ReceiveTransmitReport(ctx context.Context) (TransmitReport, error) {
	done, err := s.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReceiveTransmitReport(s.number, tag)
	})
	if err != nil || done.Datagram == nil {
		return TransmitReport{}, err
	}
	found := done.Datagram
	report := TransmitReport{ID: found.TransmitID, Stage: TransmitStage(found.TransmitStage)}
	if found.Known&datagramTimestamp != 0 {
		report.Time = nanoseconds(found.Timestamp)
	}
	return report, nil
}

const (
	datagramTimestamp = 1 << iota
	datagramHopLimit
	datagramTrafficClass
	datagramDestination
	_
	datagramIncomplete
	datagramUndivided
)

func nanoseconds(since1970 uint64) time.Time {
	return time.Unix(int64(since1970/1e9), int64(since1970%1e9)) // #nosec G115 -- both fit.
}

// Details is what a socket reports of a datagram, if its options turned it on.
type Details struct {
	// Time is when the system received it. It is zero if that is not known.
	Time time.Time
	// HopLimit is the TTL of IPv4 or the hop limit of IPv6, or -1.
	HopLimit int
	// TrafficClass is the type of service of IPv4 or the traffic class of IPv6, or -1.
	TrafficClass int
	// Destination is the address to which it was sent. It is not valid if that is not known.
	Destination netip.Addr
	// Interface is the index of the interface where it arrived, or 0.
	Interface uint32
	// SegmentSize is not 0 if the data is several datagrams, each of this size but the last, which
	// may be shorter.
	SegmentSize int
	// Incomplete tells that the system had more details than there was room for.
	Incomplete bool
	// Undivided tells that it is lost where one datagram ends and the next one begins.
	Undivided bool
}

func details(found *ffi.Datagram) Details {
	told := Details{HopLimit: -1, TrafficClass: -1}
	if found == nil {
		return told
	}
	known := func(what uint32) bool { return found.Known&what != 0 }
	if known(datagramTimestamp) {
		told.Time = nanoseconds(found.Timestamp)
	}
	if known(datagramHopLimit) {
		told.HopLimit = int(found.HopLimit)
	}
	if known(datagramTrafficClass) {
		told.TrafficClass = int(found.TrafficClass)
	}
	if known(datagramDestination) {
		told.Destination = address(found.Destination).IP
	}
	told.Interface = found.Interface
	told.SegmentSize = int(found.SegmentSize)
	told.Incomplete, told.Undivided = known(datagramIncomplete), known(datagramUndivided)
	return told
}

// Received is a datagram.
type Received struct {
	// Len is its number of bytes.
	Len int
	// From is the sender. It is not valid if the system did not tell.
	From netip.AddrPort
	// Truncated tells that the datagram was longer. The rest is gone.
	Truncated bool
	// Details is what else the socket reports.
	Details Details
}

// ReceiveFrom receives one datagram into p, which is not empty.
func (s *Socket) ReceiveFrom(ctx context.Context, p []byte) (Received, error) {
	done, err := s.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReceiveFrom(s.number, len(p), tag)
	})
	received := Received{Len: copy(p, done.Data), Truncated: done.Value != 0, Details: details(done.Datagram)}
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
