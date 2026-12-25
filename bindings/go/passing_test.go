package charon_test

import (
	"context"
	"io"
	"os"
	"runtime"
	"testing"
	"time"

	charon "github.com/h3xc4t/charon/bindings/go"
)

func pair(t *testing.T, engine *charon.Engine) (client, server *charon.Socket) {
	t.Helper()
	ctx := t.Context()
	// A relative path, because the system limits its length.
	address := charon.Address{Family: charon.UnixPath, Name: "passing.socket"}
	if err := os.Remove(address.Name); err != nil {
		want(t, err, os.ErrNotExist)
	}
	listener, err := engine.Socket(ctx, charon.UnixPath, charon.Stream, 0)
	want(t, err, nil)
	client, err = engine.Socket(ctx, charon.UnixPath, charon.Stream, 0)
	want(t, err, nil)
	want(t, listener.Bind(ctx, address), nil)
	want(t, listener.Listen(ctx, 1), nil)
	want(t, client.Connect(ctx, address), nil)
	want(t, os.Remove(address.Name), nil)
	server, err = listener.Accept(ctx)
	want(t, err, nil)
	want(t, listener.Close(), nil)
	return client, server
}

func TestPassingFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses it")
	}
	ctx := t.Context()
	engine := start(t, charon.Config{
		Quirks: charon.QuirkRecvHandlesLateCloexec | charon.QuirkUnixPathConnectMayBlock,
	})
	client, server := pair(t, engine)
	reader, writer, err := engine.Pipe(ctx)
	want(t, err, nil)
	want(t, client.SendFiles(ctx, 200, writer, client.File), nil)
	want(t, writer.Close(), nil)
	marker, files, err := server.ReceiveFiles(ctx, 16)
	want(t, err, nil)
	same(t, marker, 200)
	same(t, len(files), 2)
	_, err = files[0].Write(ctx, []byte("hello"))
	want(t, err, nil)
	want(t, files[0].Close(), nil)
	buffer := make([]byte, 9)
	size, err := reader.Read(ctx, buffer)
	want(t, err, nil)
	same(t, string(buffer[:size]), "hello")
	_, err = reader.Read(ctx, buffer)
	want(t, err, io.EOF)
	want(t, files[1].Socket().Shutdown(ctx, charon.Sending), nil)
	want(t, files[1].Close(), nil)
	_, _, err = server.ReceiveFiles(ctx, 1)
	want(t, err, io.EOF)

	want(t, server.SendFiles(ctx, 0, client.File, client.File), nil)
	_, _, err = client.ReceiveFiles(ctx, 1)
	want(t, err, charon.LimitReached)
	want(t, client.SendFiles(ctx, 0), charon.InvalidInput)
	_, _, err = client.ReceiveFiles(ctx, 17)
	want(t, err, charon.InvalidInput)
	brief, stop := context.WithTimeout(ctx, time.Millisecond)
	defer stop()
	_, _, err = client.ReceiveFiles(brief, 1)
	want(t, err, context.DeadlineExceeded)
}
