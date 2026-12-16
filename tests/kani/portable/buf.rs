use super::*;

/// A symbolic buffer source with arbitrary `usize` capacity and initial
/// initialised prefix, exercising every `IoBuf` transition without bounding
/// sizes to small allocations.
struct SymbolicSource {
    cap: usize,
    init: usize,
}

// SAFETY: Kani model source; no pointer is ever dereferenced.
unsafe impl OpaqueSource for SymbolicSource {
    fn capacity(&self) -> usize {
        self.cap
    }

    fn initially_initialized(&self) -> usize {
        self.init
    }
}

// SAFETY: Kani model source; no pointer is ever dereferenced.
unsafe impl KernelSource for SymbolicSource {
    fn as_ptr(&self) -> NonNull<u8> {
        NonNull::dangling()
    }
}

fn check_invariant<S: OpaqueSource, St: BufState>(buf: &IoBuf<S, St>) {
    assert!(buf.len <= buf.initialized, "len exceeded initialized");
    assert!(buf.initialized <= buf.capacity(), "initialized exceeded capacity");
}

fn any_valid_symbolic() -> IoBuf<SymbolicSource, Unsubmitted> {
    let cap: usize = kani::any();
    let initialized: usize = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= initialized && initialized <= cap);
    let buf = IoBuf {
        source: SymbolicSource { cap, init: initialized },
        len,
        initialized,
        state: PhantomData,
    };
    check_invariant(&buf);
    buf
}

/// Wrapping any source establishes `0 == len <= initialized <= capacity`,
/// clamping `initially_initialized()` at `capacity()`.
#[kani::proof]
fn iobuf_new_establishes_initialized_invariant() {
    let cap: usize = kani::any();
    let init: usize = kani::any();
    let buf = IoBuf::new(SymbolicSource { cap, init });
    check_invariant(&buf);
    assert_eq!(buf.len(), 0);
    assert_eq!(buf.initialized(), init.min(cap));
}

/// An inhabited tail type so Kani does not need to lower uninhabited `Nil`
/// while proving `widen`/`narrow` preserve `len` and `initialized`.
struct OtherSource;

// SAFETY: Kani model source; zero capacity, no pointer is ever dereferenced.
unsafe impl OpaqueSource for OtherSource {
    fn capacity(&self) -> usize {
        0
    }

    fn initially_initialized(&self) -> usize {
        0
    }
}

/// From any valid `IoBuf` state (`0 <= len <= initialized <= capacity`), every
/// length, initialisation, lifecycle and buffer-set transition preserves the
/// invariant without arithmetic overflow and never shrinks `initialized`.
#[kani::proof]
fn iobuf_transitions_preserve_initialized_invariant() {
    type Pair = Cons<SymbolicSource, OtherSource>;

    let mut buf = any_valid_symbolic();
    let cap = buf.capacity();
    let old_len = buf.len();
    let old_init = buf.initialized();

    let op: u8 = kani::any();
    kani::assume(op < 8);
    match op {
        0 => {
            let new_len: usize = kani::any();
            kani::assume(new_len <= old_init);
            buf.set_len(new_len);
            check_invariant(&buf);
            assert_eq!(buf.len(), new_len);
            assert_eq!(buf.initialized(), old_init);
        }
        1 => {
            buf.clear();
            check_invariant(&buf);
            assert_eq!(buf.len(), 0);
            assert_eq!(buf.initialized(), old_init);
        }
        2 => {
            let target: usize = kani::any();
            kani::assume(target <= cap);
            // SAFETY: Kani symbolic model; no bytes are dereferenced.
            unsafe { buf.assume_init_to(target) };
            check_invariant(&buf);
            assert_eq!(buf.len(), old_len);
            assert_eq!(buf.initialized(), old_init.max(target));
        }
        3 => {
            let cnt: usize = kani::any();
            kani::assume(cnt <= cap - old_len);
            // SAFETY: Kani symbolic model; no bytes are dereferenced.
            unsafe { buf.advance_mut(cnt) };
            check_invariant(&buf);
            assert_eq!(buf.len(), old_len + cnt);
            assert_eq!(buf.initialized(), old_init.max(old_len + cnt));
        }
        4 => {
            let done = buf.unsent();
            check_invariant(&done);
            let reset = done.reset();
            check_invariant(&reset);
            assert_eq!(reset.len(), old_len);
            assert_eq!(reset.initialized(), old_init);
        }
        5 => {
            let done = buf.unread();
            check_invariant(&done);
            let reset = done.reset();
            check_invariant(&reset);
            assert_eq!(reset.len(), 0);
            assert_eq!(reset.initialized(), old_init);
        }
        6 => {
            let written: usize = kani::any();
            let running = buf.submit();
            let done = if kani::any() {
                // SAFETY: Kani symbolic model; no kernel holds a pointer.
                unsafe { running.complete() }
            } else {
                // SAFETY: Kani symbolic model; no kernel holds a pointer.
                unsafe { running.cancel().complete_with_len(written) }
            };
            check_invariant(&done);
            assert!(done.initialized() >= old_init);
            let reset = done.reset();
            check_invariant(&reset);
        }
        _ => {
            let widened = buf.widen::<Pair, _>();
            check_invariant(&widened);
            let Ok(narrowed) = widened.narrow::<SymbolicSource, _>() else {
                panic!("head member must narrow back");
            };
            check_invariant(&narrowed);
            assert_eq!(narrowed.len(), old_len);
            assert_eq!(narrowed.initialized(), old_init);
        }
    }
}

/// Real `CpuWritable` filling and eager-zeroing operations on `Heap` buffers
/// (capacity up to 4 bytes, bounded for CBMC allocation tractability) preserve
/// `0 <= len <= initialized <= capacity` and stay within allocation bounds.
#[kani::proof]
#[kani::unwind(6)]
fn iobuf_cpu_writable_ops_preserve_initialized_invariant() {
    let cap: usize = kani::any();
    kani::assume(cap <= 4);
    let zeroed: bool = kani::any();
    let mut buf = if zeroed {
        let Ok(buf) = IoBuf::try_heap_zeroed(cap) else { return };
        buf
    } else {
        let Ok(buf) = IoBuf::try_heap(cap) else { return };
        buf
    };
    check_invariant(&buf);

    let seed_len: usize = kani::any();
    kani::assume(seed_len <= cap);
    let seed: [u8; 4] = kani::any();
    let copied = buf.fill_from(&seed[..seed_len]);
    assert_eq!(copied, seed_len);
    check_invariant(&buf);

    let keep_len: usize = kani::any();
    kani::assume(keep_len <= buf.initialized());
    buf.set_len(keep_len);
    let old_len = buf.len();
    let old_init = buf.initialized();

    let op: u8 = kani::any();
    kani::assume(op < 4);
    let payload: [u8; 4] = kani::any();
    let payload_len: usize = kani::any();
    kani::assume(payload_len <= 4);
    match op {
        0 => {
            let n = buf.fill_from(&payload[..payload_len]);
            assert_eq!(n, payload_len.min(cap));
            assert_eq!(buf.len(), n);
            assert_eq!(buf.initialized(), old_init.max(n));
        }
        1 => {
            let n = buf.put_slice(&payload[..payload_len]);
            assert_eq!(n, payload_len.min(cap - old_len));
            assert_eq!(buf.len(), old_len + n);
            assert_eq!(buf.initialized(), old_init.max(old_len + n));
        }
        2 => {
            buf.zero_init();
            assert_eq!(buf.len(), old_len);
            assert_eq!(buf.initialized(), cap);
        }
        _ => {
            buf.zero_fill();
            assert_eq!(buf.len(), cap);
            assert_eq!(buf.initialized(), cap);
        }
    }
    check_invariant(&buf);
}
