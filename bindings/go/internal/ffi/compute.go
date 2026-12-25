package ffi

// #include "charon.h"
import "C"

import (
	"runtime"
	"unsafe"
)

// Function is a function of the library that computes.
type Function int

// The functions.
const (
	Encrypt Function = iota
	Decrypt
	Hash
	MAC
	DeriveKey
	Sign
	Verify
	ExchangeKey
	Seal
	Unseal
	Compress
	Decompress
	Checksum
)

// Input has the members of charon_input.
type Input struct {
	Algorithm                                     uint32
	DER                                           bool
	Number                                        uint64
	Data, Key, Nonce, Associated, Info, Signature []byte
}

// Compute starts a computation. The library copies the input before this returns.
func (e Engine) Compute(function Function, input Input, tag uint64) (uint64, Status) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	part := func(data []byte) C.charon_part {
		if len(data) == 0 {
			return C.charon_part{}
		}
		pinner.Pin(unsafe.SliceData(data))
		return C.charon_part{data: (*C.uint8_t)(unsafe.SliceData(data)), len: C.size_t(len(data))}
	}
	raw := C.charon_input{
		algorithm:  C.uint32_t(input.Algorithm),
		number:     C.uint64_t(input.Number),
		data:       part(input.Data),
		key:        part(input.Key),
		nonce:      part(input.Nonce),
		associated: part(input.Associated),
		info:       part(input.Info),
		signature:  part(input.Signature),
	}
	if input.DER {
		raw.key_format = C.CHARON_KEY_DER
	}
	var operation C.uint64_t
	var started C.charon_error
	switch function {
	case Encrypt:
		started = C.charon_encrypt(e.raw, &raw, C.uint64_t(tag), &operation)
	case Decrypt:
		started = C.charon_decrypt(e.raw, &raw, C.uint64_t(tag), &operation)
	case Hash:
		started = C.charon_hash(e.raw, &raw, C.uint64_t(tag), &operation)
	case MAC:
		started = C.charon_mac(e.raw, &raw, C.uint64_t(tag), &operation)
	case DeriveKey:
		started = C.charon_derive_key(e.raw, &raw, C.uint64_t(tag), &operation)
	case Sign:
		started = C.charon_sign(e.raw, &raw, C.uint64_t(tag), &operation)
	case Verify:
		started = C.charon_verify(e.raw, &raw, C.uint64_t(tag), &operation)
	case ExchangeKey:
		started = C.charon_exchange_key(e.raw, &raw, C.uint64_t(tag), &operation)
	case Seal:
		started = C.charon_seal(e.raw, &raw, C.uint64_t(tag), &operation)
	case Unseal:
		started = C.charon_unseal(e.raw, &raw, C.uint64_t(tag), &operation)
	case Compress:
		started = C.charon_compress(e.raw, &raw, C.uint64_t(tag), &operation)
	case Decompress:
		started = C.charon_decompress(e.raw, &raw, C.uint64_t(tag), &operation)
	case Checksum:
		started = C.charon_checksum(e.raw, &raw, C.uint64_t(tag), &operation)
	}
	return uint64(operation), status(started)
}
