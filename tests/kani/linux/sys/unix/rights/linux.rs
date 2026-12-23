use super::*;

/// Every list of descriptors that fits is encoded as one rights record that
/// reads back whole, in order, and fills exactly the length reported.
#[kani::proof]
#[kani::unwind(18)]
fn a_sent_rights_record_reads_back() {
    let handles: [RawFd; MAX_HANDLES] = kani::any();
    let count: usize = kani::any();
    let mut control = Control::empty();
    let Ok(space) = control.send(&Send { marker: kani::any(), count, handles }) else {
        assert!(count > MAX_HANDLES);
        return;
    };
    assert!(count <= MAX_HANDLES && space <= SPACE);
    let (level, kind, data, next) = record(&control.bytes[..space]).expect("one whole record");
    assert_eq!((level, kind, next), (libc::SOL_SOCKET, libc::SCM_RIGHTS, space));
    let (read, whole) = numbers(data);
    assert!(whole);
    let mut seen = 0;
    for number in read {
        assert_eq!(number, handles[seen]);
        seen += 1;
    }
    assert_eq!(seen, count);
}

/// Whatever the control bytes hold, the walk over them ends, and its records
/// never carry more descriptors than a `HandleList` takes.
#[kani::proof]
#[kani::unwind(18)]
fn rights_records_never_exceed_the_list() {
    let storage: [u8; SPACE] = kani::any();
    let used: usize = kani::any();
    kani::assume(used <= SPACE);
    let mut bytes = &storage[..used];
    let mut total = 0;
    while let Some((_, _, data, next)) = record(bytes) {
        assert!(next >= HEADER);
        total += data.len() / FD;
        bytes = bytes.get(next..).unwrap_or_default();
    }
    assert!(total <= MAX_HANDLES);
}
