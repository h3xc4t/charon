package charon

import (
	"context"

	"github.com/h3xc4t/charon/bindings/go/internal/ffi"
)

// Changes are what can happen to a file or directory. Combine them with |.
type Changes uint32

// The changes of a file.
const (
	// ChangeDelete tells that a name of the file was removed. It may have others.
	ChangeDelete Changes = 1 << iota
	// ChangeWrite tells that the contents changed, or the entries of a directory.
	ChangeWrite
	// ChangeExtend tells that a write made the file longer.
	ChangeExtend
	// ChangeAttributes also tells of a truncation.
	ChangeAttributes
	// ChangeLink tells that the file got another name.
	ChangeLink
	// ChangeRename tells that the file was renamed.
	ChangeRename
	// ChangeRevoke tells that the file system was unmounted. It ends each watch.
	ChangeRevoke
)

// Parity is the parity bit of a serial line.
type Parity uint32

// The parities.
const (
	NoParity Parity = iota
	EvenParity
	OddParity
)

// FlowControl is how the ends of a serial line stop each other.
type FlowControl uint32

// The kinds of flow control.
const (
	NoFlowControl FlowControl = iota
	// HardwareFlowControl uses the RTS and CTS lines.
	HardwareFlowControl
	// SoftwareFlowControl uses the characters XON and XOFF.
	SoftwareFlowControl
)

// SerialSettings are how a serial line sends and receives.
type SerialSettings struct {
	// Baud is the number of bits per second.
	Baud uint32
	// DataBits is 5 to 8. 0 means 8.
	DataBits uint32
	Parity   Parity
	// StopBits is 1 or 2. 0 means 1.
	StopBits uint32
	Flow     FlowControl
}

// SerialQueue is what a serial line has not given or sent yet. Combine them with |.
type SerialQueue uint32

// The bytes that a serial line can discard.
const (
	// UnreadBytes are bytes that came and were not read.
	UnreadBytes SerialQueue = 1 << iota
	// UnsentBytes are bytes that were written and not sent.
	UnsentBytes
)

// LineEvents are what can happen on a serial line. Combine them with |.
type LineEvents uint32

// The events of a serial line. Linux has only LineCTS, LineDSR, LineCarrier and LineRing.
const (
	// LineInput tells that a byte arrived.
	LineInput LineEvents = 1 << 0
	// LineOutputEmpty tells that the last byte to send left the buffer.
	LineOutputEmpty LineEvents = 1 << 2
	// LineCTS tells that clear to send changed.
	LineCTS LineEvents = 1 << 3
	// LineDSR tells that data set ready changed.
	LineDSR LineEvents = 1 << 4
	// LineCarrier tells that carrier detect changed.
	LineCarrier LineEvents = 1 << 5
	// LineBreak tells that the peer sent a break.
	LineBreak LineEvents = 1 << 6
	// LineError tells that a byte arrived broken or was lost.
	LineError LineEvents = 1 << 7
	// LineRing tells that the line rang, or stopped to.
	LineRing LineEvents = 1 << 8
)

// SMBusTransfer is a kind of transfer with an I2C device.
type SMBusTransfer uint32

// The transfers. A byte or word goes with a command, except for ReceiveByte and SendByte.
const (
	// QuickRead sends only the address, with the read bit.
	QuickRead SMBusTransfer = iota
	// QuickWrite sends only the address, with the write bit.
	QuickWrite
	ReceiveByte
	SendByte
	ReadByte
	WriteByte
	ReadWord
	WriteWord
)

func (f *File) control(ctx context.Context, function ffi.DeviceFunction, input uint32) error {
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Device(function, f.number, input, tag)
	})
}

func (f *File) ask(ctx context.Context, function ffi.DeviceFunction, input uint32) (uint32, error) {
	done, err := f.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.Device(function, f.number, input, tag)
	})
	return uint32(done.Value), err // #nosec G115 -- flags of 32 bits.
}

// Watch waits for one of these changes of the file or directory, and returns what happened. Linux
// needs io_uring, and illumos and Solaris need QuirkWatchMissesTruncation. Windows takes only a
// directory, and only changes of its entries and attributes.
func (f *File) Watch(ctx context.Context, changes Changes) (Changes, error) {
	seen, err := f.ask(ctx, ffi.Watch, uint32(changes))
	return Changes(seen), err
}

// WaitFence waits for the work behind a sync_file of Linux, such as that of a GPU.
func (f *File) WaitFence(ctx context.Context) error { return f.control(ctx, ffi.FenceWait, 0) }

// ConfigureSerial puts a serial line in raw mode with these settings. If the system does not take all
// of them, it gets the old ones back.
func (f *File) ConfigureSerial(ctx context.Context, settings SerialSettings) error {
	if settings.DataBits == 0 {
		settings.DataBits = 8
	}
	if settings.StopBits == 0 {
		settings.StopBits = 1
	}
	raw := ffi.Serial{
		Baud:     settings.Baud,
		DataBits: settings.DataBits,
		Parity:   uint32(settings.Parity),
		StopBits: settings.StopBits,
		Flow:     uint32(settings.Flow),
	}
	return f.engine.do(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.ConfigureSerial(f.number, raw, tag)
	})
}

// DiscardSerial discards bytes of a serial line that were not read, or not sent.
func (f *File) DiscardSerial(ctx context.Context, queues SerialQueue) error {
	return f.control(ctx, ffi.SerialDiscard, uint32(queues))
}

// SetExclusive refuses further opens of a serial line, or allows them again.
func (f *File) SetExclusive(ctx context.Context, exclusive bool) error {
	if exclusive {
		return f.control(ctx, ffi.SerialExclusive, 1)
	}
	return f.control(ctx, ffi.SerialExclusive, 0)
}

// DrainSerial waits until a serial line has sent everything. This needs QuirkPoolMayWait.
func (f *File) DrainSerial(ctx context.Context) error { return f.control(ctx, ffi.SerialDrain, 0) }

// WaitSerial waits for one of these events of a serial line, and returns what happened. Linux needs
// QuirkPoolMayWait. Only Linux and Windows have this.
func (f *File) WaitSerial(ctx context.Context, events LineEvents) (LineEvents, error) {
	seen, err := f.ask(ctx, ffi.SerialWait, uint32(events))
	return LineEvents(seen), err
}

// I2CFunctions asks an I2C adapter of Linux for its functions, the bits I2C_FUNC_*.
func (f *File) I2CFunctions(ctx context.Context) (uint32, error) {
	return f.ask(ctx, ffi.I2CFunctions, 0)
}

// SelectI2C selects the device that later transfers go to, by its address from 0 to 127.
func (f *File) SelectI2C(ctx context.Context, address uint8) error {
	return f.control(ctx, ffi.I2CSelect, uint32(address))
}

// TransferSMBus runs a transfer with the selected device, and returns the byte or word that it read.
// The command and the value are 0 for a transfer that has none.
func (f *File) TransferSMBus(
	ctx context.Context, transfer SMBusTransfer, command uint8, value uint16,
) (uint16, error) {
	done, err := f.engine.run(ctx, func(native ffi.Engine, tag uint64) (uint64, ffi.Status) {
		return native.TransferSMBus(f.number, uint32(transfer), command, value, tag)
	})
	return uint16(done.Value), err // #nosec G115 -- a word.
}
