// Quic-go takes one end of the quic_between_hosts test of Charon: it returns the
// stream and the datagrams of each client, or sends them and checks what comes back.
//
//	go run . listen 127.0.0.1:4433 ../../unit/portable/quic/fixtures
//	go run . connect 127.0.0.1:4433 ../../unit/portable/quic/fixtures
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	total     = 4 << 20
	datagrams = 20
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: quic-go listen|connect ADDRESS FIXTURES")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var err error
	switch os.Args[1] {
	case "listen":
		err = listen(ctx, os.Args[2], os.Args[3])
	case "connect":
		err = connect(ctx, os.Args[2], os.Args[3])
	default:
		err = errors.New("the first argument is listen or connect")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func config() *quic.Config {
	return &quic.Config{EnableDatagrams: true}
}

func listen(ctx context.Context, address, fixtures string) error {
	leaf, err := os.ReadFile(filepath.Join(fixtures, "leaf.der"))
	if err != nil {
		return err
	}
	der, err := os.ReadFile(filepath.Join(fixtures, "leaf.key.der"))
	if err != nil {
		return err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return err
	}
	listener, err := quic.ListenAddr(address, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: key}},
		NextProtos:   []string{"charon-hosts"},
		MinVersion:   tls.VersionTLS13,
	}, config())
	if err != nil {
		return err
	}
	for {
		connection, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		go func() {
			for {
				datagram, err := connection.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				_ = connection.SendDatagram(datagram) // may be lost, as on a network
			}
		}()
		stream, err := connection.AcceptStream(ctx)
		if err != nil {
			return err
		}
		count, err := io.Copy(stream, stream)
		if err != nil {
			return err
		}
		if err := stream.Close(); err != nil {
			return err
		}
		<-connection.Context().Done()
		fmt.Println("returned", count, "bytes:", context.Cause(connection.Context()))
	}
}

func connect(ctx context.Context, address, fixtures string) error {
	der, err := os.ReadFile(filepath.Join(fixtures, "ca.der"))
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	connection, err := quic.DialAddr(ctx, address, &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		NextProtos: []string{"charon-hosts"},
		MinVersion: tls.VersionTLS13,
	}, config())
	if err != nil {
		return err
	}
	datagram := bytes.Repeat([]byte{7}, 1000)
	for range datagrams {
		if err := connection.SendDatagram(datagram); err != nil {
			return err
		}
	}
	back := make(chan int)
	go func() {
		count := 0
		for count < datagrams {
			wait, cancel := context.WithTimeout(ctx, 2*time.Second)
			got, err := connection.ReceiveDatagram(wait)
			cancel()
			if err != nil {
				break
			}
			if bytes.Equal(got, datagram) {
				count++
			}
		}
		back <- count
	}()
	sent := make([]byte, total)
	for i := range sent {
		sent[i] = byte(i % 251)
	}
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() {
		_, err := stream.Write(sent)
		failed <- errors.Join(err, stream.Close())
	}()
	got, err := io.ReadAll(stream)
	if err := errors.Join(err, <-failed); err != nil {
		return err
	}
	count := <-back
	if !bytes.Equal(got, sent) || count == 0 {
		return fmt.Errorf("%d bytes and %d datagrams came back, not all intact", len(got), count)
	}
	fmt.Println(len(got), "bytes and", count, "of", datagrams, "datagrams came back")
	return connection.CloseWithError(0, "done")
}
