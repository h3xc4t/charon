package charon_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func TestDatagramsAndNames(t *testing.T) {
	ctx := t.Context()
	engine := start(t, charon.Config{Quirks: charon.QuirkDNSMayBlock})
	found, err := engine.Resolve(ctx, "127.0.0.1", 0, charon.Unnamed)
	want(t, err, nil)
	same(t, found[0], netip.MustParseAddrPort("127.0.0.1:0"))
	_, err = engine.Resolve(ctx, "a", 0, charon.UnixPath)
	want(t, err, charon.InvalidInput)

	stream, err := engine.Socket(ctx, charon.IPv4, charon.Stream, 0)
	want(t, err, nil)
	want(t, stream.SetOption(ctx, charon.OptionTTL, 9), nil)
	want(t, stream.SetOption(ctx, charon.OptionReceiveLow, 2), nil)
	want(t, stream.SetOptionName(ctx, charon.NameCongestion, ""), charon.InvalidInput)
	if runtime.GOOS == "linux" {
		want(t, stream.SetOptionName(ctx, charon.NameCongestion, "cubic"), nil)
	} else {
		want(t, stream.SetOptionName(ctx, charon.NameTCPStack, "freebsd"), charon.Unsupported)
	}
	want(t, stream.SetOption(ctx, charon.OptionLinger, charon.LingerOff), nil)
	want(t, stream.SetOption(ctx, charon.OptionTTL, 256), charon.InvalidInput)

	probes := charon.WithOption(charon.OptionKeepAliveCount, 4)
	set, err := engine.Socket(ctx, charon.IPv4, charon.Stream, 0, charon.WithOption(charon.OptionNoDelay, 1), probes)
	want(t, err, nil)
	want(t, set.Close(), nil)
	set, err = engine.Socket(ctx, charon.IPv4, charon.Stream, 0, charon.WithName(charon.NameDevice, "lo"))
	if runtime.GOOS == "linux" {
		want(t, err, nil)
		want(t, set.Close(), nil)
	} else {
		want(t, err, charon.Unsupported)
	}
	for _, wrong := range [][]charon.Setting{
		{probes, probes},
		{charon.WithOption(charon.OptionMulticastTTL, 256)},
		{charon.WithName(charon.NameDevice, "")},
		{charon.WithMulticastGroup(netip.MustParseAddr("10.1.2.3"), 0)},
		{charon.WithMulticastGroup(netip.Addr{}, 0)},
	} {
		_, err = engine.Socket(ctx, charon.IPv4, charon.Stream, 0, wrong...)
		want(t, err, charon.InvalidInput)
	}
	set, err = engine.Socket(ctx, charon.IPv4, charon.Datagram, 0,
		charon.WithMulticastGroup(netip.MustParseAddr("239.1.2.3"), 0x7f000001))
	want(t, err, nil)
	want(t, set.Close(), nil)

	var ends [2]*charon.Socket
	var own [2]netip.AddrPort
	for i := range ends {
		ends[i], err = engine.Socket(ctx, charon.IPv4, charon.Datagram, 0)
		want(t, err, nil)
		want(t, ends[i].Bind(ctx, charon.IPAddress(found[0])), nil)
		var address charon.Address
		address, err = ends[i].LocalAddress()
		want(t, err, nil)
		own[i] = netip.AddrPortFrom(address.IP, uint16(address.Port)) // #nosec G115 -- a port.
	}
	want(t, ends[0].SendTo(ctx, []byte("hello"), own[1]), nil)
	buffer := make([]byte, 2)
	received, err := ends[1].ReceiveFrom(ctx, buffer)
	want(t, err, nil)
	same(t, received, charon.Received{Len: 2, From: own[0], Truncated: true, Details: charon.Details{HopLimit: -1, TrafficClass: -1}})
	want(t, ends[1].Connect(ctx, charon.IPAddress(own[0])), nil)
	want(t, ends[1].SendDatagram(ctx, nil), nil)
	received, err = ends[0].ReceiveFrom(ctx, buffer)
	want(t, err, nil)
	same(t, received, charon.Received{From: own[1], Details: charon.Details{HopLimit: -1, TrafficClass: -1}})
}

func TestZeroCopySends(t *testing.T) {
	ctx := t.Context()
	engine := start(t, charon.Config{Quirks: charon.QuirkCopyZeroCopySend})
	socket, err := engine.Socket(ctx, charon.IPv4, charon.Datagram, 0)
	want(t, err, nil)
	want(t, socket.Bind(ctx, charon.IPAddress(netip.MustParseAddrPort("127.0.0.1:0"))), nil)
	own, err := socket.LocalAddress()
	want(t, err, nil)
	buffer := make([]byte, 9)
	arrives := func(text string) {
		t.Helper()
		received, failure := socket.ReceiveFrom(ctx, buffer)
		want(t, failure, nil)
		same(t, string(buffer[:received.Len]), text)
	}
	target := netip.AddrPortFrom(own.IP, uint16(own.Port)) // #nosec G115 -- a port.
	want(t, socket.SendToZeroCopy(ctx, []byte("to"), target), nil)
	arrives("to")
	want(t, socket.Connect(ctx, own), nil)
	want(t, socket.SendDatagramZeroCopy(ctx, []byte("peer")), nil)
	arrives("peer")
	size, err := socket.SendZeroCopy(ctx, []byte("hello"))
	want(t, err, nil)
	same(t, size, 5)
	arrives("hello")
}

func TestPipes(t *testing.T) {
	ctx := t.Context()
	engine := start(t, charon.Config{Capacity: 4, Quirks: charon.QuirkPoolMayWait})
	// More often than there are places, and each time canceled a little later.
	for turn := range 200 {
		brief, stop := context.WithTimeout(ctx, time.Duration(turn)*time.Microsecond)
		one, two, err := engine.Pipe(brief)
		stop()
		if err == nil {
			want(t, one.Close(), nil)
			want(t, two.Close(), nil)
		}
	}
	reader, writer, err := engine.Pipe(ctx)
	want(t, err, nil)
	other, otherWriter, err := engine.Pipe(ctx)
	want(t, err, nil)
	_, _, err = engine.Pipe(ctx)
	want(t, err, charon.Busy)
	_, err = writer.Write(ctx, []byte("pipe"))
	want(t, err, nil)
	splices, err := engine.Supports("Splice")
	want(t, err, nil)
	if splices {
		n, teed := otherWriter.Tee(ctx, reader, 100)
		want(t, teed, nil)
		same(t, n, 4)
		n, err = otherWriter.Splice(ctx, charon.CurrentPosition, reader, charon.CurrentPosition, 100)
		want(t, err, nil)
		same(t, n, 4)
		expect(t, other, "pipepipe")
	} else {
		_, err = otherWriter.Tee(ctx, reader, 100)
		want(t, err, charon.Unsupported)
		expect(t, reader, "pipe")
	}
	for _, end := range []*charon.File{reader, writer, other, otherWriter} {
		want(t, end.Close(), nil)
	}
}

func expect(t *testing.T, file *charon.File, text string) {
	t.Helper()
	buffer := make([]byte, 100)
	n, err := file.Read(t.Context(), buffer)
	want(t, err, nil)
	same(t, string(buffer[:n]), text)
}

func TestDatagramDetails(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, charon.Config{})
	on := func(options ...charon.StreamOption) []charon.Setting {
		settings := make([]charon.Setting, len(options))
		for i, option := range options {
			settings[i] = charon.WithOption(option, 1)
		}
		return settings
	}
	receiver, err := engine.Socket(ctx, charon.IPv4, charon.Datagram, 0, on(charon.OptionReportHopLimit,
		charon.OptionReportTrafficClass, charon.OptionReportTimestamp, charon.OptionReportDestination)...)
	want(t, err, nil)
	home := netip.MustParseAddr("127.0.0.1")
	want(t, receiver.Bind(ctx, charon.IPAddress(netip.AddrPortFrom(home, 0))), nil)
	own, err := receiver.LocalAddress()
	want(t, err, nil)
	to := netip.AddrPortFrom(own.IP, uint16(own.Port)) // #nosec G115 -- a port.

	settings := []charon.Setting{charon.WithOption(charon.OptionTTL, 9)}
	linux := runtime.GOOS == "linux"
	if linux {
		settings = append(settings, on(charon.OptionTransmitReports)...)
	}
	sender, err := engine.Socket(ctx, charon.IPv4, charon.Datagram, 0, settings...)
	want(t, err, nil)
	want(t, sender.SendMessage(ctx, []byte("hello"), to, charon.SendDetails{Source: home}), nil)
	received, err := receiver.ReceiveFrom(ctx, make([]byte, 9))
	want(t, err, nil)
	same(t, received.Len, 5)
	same(t, received.Details.HopLimit, 9)
	same(t, received.Details.TrafficClass, 0)
	same(t, received.Details.Destination, home)
	same(t, received.Details.SegmentSize, 0)
	same(t, time.Since(received.Details.Time).Abs() < time.Hour, true)

	report, err := sender.ReceiveTransmitReport(ctx)
	if linux {
		want(t, err, nil)
		same(t, report.ID, 0)
		same(t, report.Stage != 0 && !report.Time.IsZero(), true)
	} else {
		want(t, err, charon.Unsupported)
	}
	want(t, sender.SendMessage(ctx, nil, netip.AddrPort{}, charon.SendDetails{Interface: 1}), charon.InvalidInput)
}

func TestFailedTransferTellsWhatIsLost(t *testing.T) {
	engine := start(t, charon.Config{Quirks: charon.QuirkPoolMayWait})
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "file")
	want(t, os.WriteFile(path, nil, 0o600), nil)
	file, err := engine.OpenAt(ctx, charon.Path{Name: path}, charon.ForReading)
	want(t, err, nil)
	reader, writer, err := engine.Pipe(ctx)
	want(t, err, nil)
	defer func() { want(t, errors.Join(file.Close(), reader.Close(), writer.Close()), nil) }()
	_, err = writer.Write(ctx, []byte("gone"))
	want(t, err, nil)
	_, err = file.Transfer(ctx, 0, reader, charon.CurrentPosition, 4)
	var failure *charon.Error
	if !errors.As(err, &failure) {
		t.Fatalf("got %v", err)
	}
	same(t, failure.Transferred, 0)
	// A system that moves the bytes itself refuses before it takes them.
	if failure.Effect == charon.NoEffect {
		same(t, failure.Lost, 0)
		left := make([]byte, 9)
		n, err := reader.Read(ctx, left)
		want(t, err, nil)
		same(t, string(left[:n]), "gone")
		return
	}
	same(t, failure.Effect, charon.PartialLoss)
	same(t, failure.Lost, 4)
}
