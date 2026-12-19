use super::*;
use crate::buf::Heap;

fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::try_heap(bytes.len()).expect("heap");
    buf.fill_from(bytes);
    buf
}

#[test]
fn copies_exactly_len_and_nothing_past_it() {
    let from = filled(b"styx");
    let to = filled(b"......");
    let copy = MemCopy::new(&from, &to, 3).expect("valid");
    assert_eq!(copy.len(), 3);
    assert_eq!(copy.run(), 3);
    assert_eq!(to.as_slice(), b"sty...");
    assert_eq!(from.as_slice(), b"styx");
}

#[test]
fn an_empty_copy_touches_nothing() {
    let from = filled(b"a");
    let to = filled(b"b");
    assert_eq!(MemCopy::new(&from, &to, 0).expect("valid").run(), 0);
    assert_eq!(to.as_slice(), b"b");
}

/// The source bounds a copy by its `len`, the destination by its
/// capacity.
#[test]
fn a_copy_longer_than_either_buffer_is_refused() {
    let mut from = IoBuf::try_heap(8).expect("heap");
    from.fill_from(b"lethe");
    let to = IoBuf::try_heap(4).expect("heap");
    let too_long = |len| MemCopy::new(&from, &to, len).map(|_| ()).map_err(|e| e.kind());
    assert_eq!(too_long(4), Ok(()));
    assert_eq!(too_long(5), Err(ErrorKind::InvalidInput));
    let to = IoBuf::try_heap(8).expect("heap");
    assert_eq!(
        MemCopy::new(&from, &to, 6).map(|_| ()).map_err(|e| e.kind()),
        Err(ErrorKind::InvalidInput)
    );
}

/// Memory only the kernel reaches, as any source is unless it says
/// otherwise.
struct Opaque(Heap);

// SAFETY: the `Heap`'s, which this value holds; only `KernelSource` is
// implemented, so no CPU slice is ever formed from it.
unsafe impl crate::buf::OpaqueSource for Opaque {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    fn initially_initialized(&self) -> usize {
        self.0.capacity()
    }
}

// SAFETY: the `Heap`'s; `cpu_view` keeps its default, `Kernel`.
unsafe impl KernelSource for Opaque {
    fn as_ptr(&self) -> core::ptr::NonNull<u8> {
        self.0.as_ptr()
    }
}

/// Neither end may be memory the CPU may not reach: the source must
/// allow loads, the destination stores.
#[test]
fn a_copy_the_cpu_may_not_make_is_refused() {
    type Set = crate::buffer_set![Heap, Opaque];
    let heap = || filled(b"acheron").widen::<Set, _>();
    let opaque = || {
        let mut buf = IoBuf::new(Opaque(Heap::try_new(8).expect("heap")));
        buf.set_len(8);
        buf.widen::<Set, _>()
    };
    let refused = |from: &IoBuf<Set, _>, to: &IoBuf<Set, _>| {
        MemCopy::new(from, to, 4).map(|_| ()).map_err(|e| e.kind())
    };
    assert_eq!(refused(&heap(), &heap()), Ok(()));
    assert_eq!(refused(&opaque(), &heap()), Err(ErrorKind::InvalidInput));
    assert_eq!(refused(&heap(), &opaque()), Err(ErrorKind::InvalidInput));
}

#[test]
fn copy_into_uninitialized_heap_initializes_destination() {
    let from = filled(b"ferryman");
    let mut to = IoBuf::try_heap(8).expect("uninit destination");
    assert_eq!(to.initialized(), 0);
    let copy = MemCopy::new(&from, &to, 8).expect("valid");
    assert_eq!(copy.run(), 8);
    // SAFETY: `copy.run()` wrote all 8 bytes from `from` into `to`.
    unsafe { to.assume_init_to(8) };
    to.set_len(8);
    assert_eq!(to.as_slice(), b"ferryman");
}

#[cfg(feature = "crypto")]
#[test]
fn crypto_requests_handle_uninitialized_destinations_under_miri() {
    use alloc::sync::Arc;
    use arbitrary_int::u24;

    use crate::cookie::CompletionCookie;
    use crate::crypto::{
        AEAD_TAG_LEN, AeadAlgorithm, AeadKey, TLS_RECORD_OVERHEAD, TlsRecordCipher, TlsTrafficKey,
    };
    use crate::net::TlsContentType;
    use crate::op::SyscallOpKind;

    let cookie = CompletionCookie::for_slot(SyscallOpKind::AeadEncrypt, u24::new(0), 0);
    let key = Arc::new(AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &[0x42; 16]).expect("key"));
    let nonce = [0x11; 12].into();
    let pt = filled(b"uninitialized-aead");

    // Seal into an uninitialised destination buffer.
    let mut ct = IoBuf::try_heap(pt.len() + AEAD_TAG_LEN).expect("ct");
    assert_eq!(ct.initialized(), 0);
    let seal = CryptoRequest::aead_seal(&key, nonce, b"aad", &pt, &ct).expect("seal");
    let event = seal.run(cookie);
    let sealed_len = usize_from(event.result.expect("seal ok"));
    assert_eq!(sealed_len, pt.len() + AEAD_TAG_LEN);
    // SAFETY: `seal.run` wrote `sealed_len` bytes into `ct`.
    unsafe { ct.assume_init_to(sealed_len) };
    ct.set_len(sealed_len);

    // Open into an uninitialised destination buffer.
    let mut out = IoBuf::try_heap(pt.len()).expect("out");
    assert_eq!(out.initialized(), 0);
    let open = CryptoRequest::aead_open(&key, nonce, b"aad", &ct, &out).expect("open");
    let open_event = open.run(cookie);
    let opened_len = usize_from(open_event.result.expect("open ok"));
    assert_eq!(opened_len, pt.len());
    // SAFETY: `open.run` wrote `opened_len` verified bytes into `out`.
    unsafe { out.assume_init_to(opened_len) };
    out.set_len(opened_len);
    assert_eq!(out.as_slice(), pt.as_slice());

    // Corrupted tag into a fresh uninitialised buffer must fail cleanly and zeroize without UB.
    ct.as_mut_slice()[0] ^= 0xff;
    let bad_dst = IoBuf::try_heap(pt.len()).expect("bad_dst");
    let bad_open = CryptoRequest::aead_open(&key, nonce, b"aad", &ct, &bad_dst).expect("bad open");
    assert_eq!(bad_open.run(cookie).result.err().map(|e| e.kind()), Some(ErrorKind::InvalidData));

    // TLS 1.3 record seal and open across uninitialised buffers.
    let tx_aead = AeadKey::from_slice(AeadAlgorithm::ChaCha20Poly1305, &[0x33; 32]).expect("tx");
    let rx_aead = AeadKey::from_slice(AeadAlgorithm::ChaCha20Poly1305, &[0x33; 32]).expect("rx");
    let tx_key = TlsTrafficKey::new(tx_aead, [0x44; 12], 0).expect("tx key");
    let rx_key = TlsTrafficKey::new(rx_aead, [0x44; 12], 0).expect("rx key");
    let tx = Arc::new(TlsRecordCipher::new(tx_key));
    let rx = Arc::new(TlsRecordCipher::new(rx_key));
    let mut wire = IoBuf::try_heap(pt.len() + TLS_RECORD_OVERHEAD).expect("wire");
    let (src_ptr, _, src_len) = pt.raw_parts();
    let (wire_ptr, wire_cap, _) = wire.raw_parts();
    let tls_seal = CryptoRequest::TlsSealRecord {
        cipher: &tx,
        content_type: TlsContentType::ApplicationData,
        src: RawBuf::new(src_ptr, src_len),
        dst: RawBuf::new(wire_ptr, wire_cap),
    };
    let wire_len = usize_from(tls_seal.run(cookie).result.expect("tls seal ok"));
    // SAFETY: `tls_seal.run` wrote `wire_len` bytes into `wire`.
    unsafe { wire.assume_init_to(wire_len) };
    wire.set_len(wire_len);

    let mut plain = IoBuf::try_heap(pt.len()).expect("plain");
    let (plain_ptr, plain_cap, _) = plain.raw_parts();
    let tls_open = CryptoRequest::TlsOpenRecord {
        cipher: &rx,
        wire: RawBuf::new(wire_ptr, wire_len),
        dst: RawBuf::new(plain_ptr, plain_cap),
    };
    let tls_event = tls_open.run(cookie);
    let plain_len = usize_from(tls_event.result.expect("tls open ok"));
    assert_eq!(tls_event.tls_record_type, Some(TlsContentType::ApplicationData));
    // SAFETY: `tls_open.run` wrote `plain_len` bytes into `plain`.
    unsafe { plain.assume_init_to(plain_len) };
    plain.set_len(plain_len);
    assert_eq!(plain.as_slice(), pt.as_slice());
}
