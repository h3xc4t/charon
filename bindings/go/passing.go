package charon

import (
	"context"
	"io"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// SendFiles sends copies of 1 to 16 open files and a byte over a connected Unix-domain socket. The
// files stay open here. Both sides then share the position of a file, and whether a socket or pipe
// waits. Windows refuses it.
func (s *Socket) SendFiles(ctx context.Context, marker byte, files ...*File) error {
	numbers := make([]uint64, len(files))
	for i, file := range files {
		numbers[i] = file.number
	}
	return s.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.SendFiles(s.number, marker, numbers, tag)
	})
}

// ReceiveFiles receives one byte and up to most files that were sent with it, at most 16. Close the
// files. File.Socket makes a socket of one. The error is io.EOF at the end of the connection.
//
// The engine needs room for most more files. If more of them come, all are closed: LimitReached.
// macOS and Solaris need QuirkRecvHandlesLateCloexec. Windows refuses it.
func (s *Socket) ReceiveFiles(ctx context.Context, most int) (marker byte, files []*File, err error) {
	done, err := s.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ReceiveFiles(s.number, max(most, 0), tag)
	})
	if err != nil {
		return 0, nil, err
	}
	if done.Transferred == 0 {
		return 0, nil, io.EOF
	}
	files = make([]*File, len(done.Files))
	for i, number := range done.Files {
		files[i] = &File{engine: s.engine, number: number}
	}
	return byte(done.Value), files, nil // #nosec G115 -- it was sent as a byte.
}

// Socket uses a file that is a socket, such as one that ReceiveFiles gave. Close one of the two.
func (f *File) Socket() *Socket { return &Socket{f} }
