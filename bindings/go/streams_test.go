package charon_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func listen(t *testing.T, engine *charon.Engine) (*charon.Socket, string) {
	t.Helper()
	ctx := t.Context()
	listener, err := engine.Socket(ctx, charon.IPv4, charon.Stream, charon.ReuseAddress)
	want(t, err, nil)
	want(t, listener.Bind(ctx, charon.IPAddress(netip.MustParseAddrPort("127.0.0.1:0"))), nil)
	want(t, listener.Listen(ctx, 64), nil)
	address, err := listener.LocalAddress()
	want(t, err, nil)
	return listener, net.JoinHostPort("127.0.0.1", strconv.FormatUint(uint64(address.Port), 10))
}

func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	peer, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", address)
	want(t, err, nil)
	want(t, peer.SetDeadline(time.Now().Add(20*time.Second)), nil)
	return peer
}

func TestStreams(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{StreamBuffers: 8, StreamBufferSize: 1024})
	listener, address := listen(t, engine)

	// More connections than wait for the loop.
	const connections = 40
	peers := make([]net.Conn, connections)
	for i := range peers {
		peers[i] = dial(t, address)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sockets []*charon.Socket
	var last error
	for socket, err := range listener.AcceptStream(ctx) {
		if last = err; err != nil {
			break
		}
		if sockets = append(sockets, socket); len(sockets) == connections {
			cancel()
		}
	}
	want(t, last, context.Canceled)
	want(t, last, charon.Canceled)
	same(t, len(sockets), connections)

	// Slower than its peer, the loop still gets all, in order.
	sent := bytes.Repeat([]byte("0123456"), 30_000)
	written := make(chan error, 1)
	go func() {
		_, err := peers[0].Write(sent)
		written <- errors.Join(err, peers[0].Close())
	}()
	var received []byte
	for data, err := range sockets[0].ReceiveStream(t.Context()) {
		want(t, err, nil)
		received = append(received, data...)
		if len(received)%5 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	want(t, <-written, nil)
	same(t, bytes.Equal(received, sent), true)

	// Leaving the loop ends the operation, so nothing uses the socket.
	_, err := peers[1].Write([]byte("x"))
	want(t, err, nil)
	for data, err := range sockets[1].ReceiveStream(t.Context()) {
		want(t, err, nil)
		same(t, string(data), "x")
		break
	}
	want(t, sockets[1].Close(), nil)

	reader, writer, err := engine.Pipe(t.Context())
	want(t, err, nil)
	_, err = writer.Write(t.Context(), []byte("pipe"))
	want(t, err, nil)
	want(t, writer.Close(), nil)
	for data, err := range reader.ReadStream(t.Context()) {
		want(t, err, nil)
		same(t, string(data), "pipe")
	}
	want(t, reader.Close(), nil)
}

// Connections that the loop does not take are closed.
func TestLeavingAnAcceptStreamClosesWhatArrived(t *testing.T) {
	t.Parallel()
	engine := start(t, charon.Config{})
	listener, address := listen(t, engine)
	peers := make([]net.Conn, 4)
	for i := range peers {
		peers[i] = dial(t, address)
	}
	for socket, err := range listener.AcceptStream(t.Context()) {
		want(t, err, nil)
		want(t, socket.Close(), nil)
		// The others arrive.
		time.Sleep(20 * time.Millisecond)
		break
	}
	want(t, listener.Close(), nil)
	for _, peer := range peers {
		_, err := peer.Read(make([]byte, 1))
		want(t, err, io.EOF)
	}

	for _, err := range listener.ReceiveStream(t.Context()) {
		want(t, err, charon.BadDescriptor)
	}
	other, _ := listen(t, engine)
	for _, err := range other.ReceiveStream(t.Context()) {
		want(t, err, charon.InvalidInput)
	}
	want(t, other.Close(), nil)
}
