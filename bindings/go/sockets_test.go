package charon_test

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func TestSockets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	engine := start(t, charon.Config{})
	listener, err := engine.Socket(ctx, charon.IPv4, charon.Stream, charon.ReuseAddress)
	want(t, err, nil)
	local := charon.IPAddress(netip.MustParseAddrPort("127.0.0.1:0"))
	want(t, listener.Bind(ctx, local), nil)
	want(t, listener.Listen(ctx, 8), nil)
	address, err := listener.LocalAddress()
	want(t, err, nil)
	same(t, address.IP, local.IP)

	client, err := engine.Socket(ctx, charon.IPv4, charon.Stream, charon.NoDelay)
	want(t, err, nil)
	_, err = client.PeerAddress()
	want(t, err, charon.NotConnected)
	want(t, client.Connect(ctx, address), nil)
	server, err := listener.Accept(ctx)
	want(t, err, nil)
	peer, err := server.PeerAddress()
	want(t, err, nil)
	own, err := client.LocalAddress()
	want(t, err, nil)
	same(t, peer, own)

	sends, err := engine.Supports("Send")
	want(t, err, nil)
	send := client.Send
	if !sends {
		send = client.Write
	}
	n, err := send(ctx, []byte("hello"))
	want(t, err, nil)
	same(t, n, 5)
	polls, err := engine.Supports("PollReady")
	want(t, err, nil)
	if polls {
		var ready charon.Readiness
		ready, err = server.Poll(ctx, charon.ReadyToRead)
		want(t, err, nil)
		same(t, ready&charon.ReadyToRead, charon.ReadyToRead)
	}
	buffer := make([]byte, 100)
	n, err = server.Receive(ctx, buffer)
	want(t, err, nil)
	same(t, string(buffer[:n]), "hello")
	want(t, client.Shutdown(ctx, charon.Sending), nil)
	_, err = server.Receive(ctx, buffer)
	want(t, err, io.EOF)

	brief, stop := context.WithTimeout(ctx, 10*time.Millisecond)
	defer stop()
	_, err = listener.Accept(brief)
	want(t, err, context.DeadlineExceeded)

	long := charon.Address{Family: charon.UnixPath, Name: strings.Repeat("a", 109)}
	want(t, client.Connect(ctx, long), charon.InvalidInput)
	want(t, client.Connect(ctx, charon.Address{Family: charon.IPv6, IP: local.IP}), charon.InvalidInput)
	want(t, client.Close(), nil)
	want(t, server.Close(), nil)
	want(t, listener.Close(), nil)
}
