use super::*;

/// A range of an object a borrowed descriptor names.
#[cfg(unix)]
#[derive(Debug)]
struct Window<'fd>(BorrowedDescriptor<'fd>, u64, usize);

// SAFETY: test-only; the borrow keeps the descriptor open for the
// value's life, and the answers never change.
#[cfg(unix)]
unsafe impl OpaqueSource for Window<'_> {
    fn capacity(&self) -> usize {
        self.2
    }

    fn initially_initialized(&self) -> usize {
        self.2
    }
}

// SAFETY: as above.
#[cfg(unix)]
unsafe impl HandleSource for Window<'_> {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        self.0
    }

    fn offset(&self) -> u64 {
        self.1
    }
}

/// A second type for the same contract, so a set can hold both.
#[cfg(unix)]
#[derive(Debug)]
struct Other<'fd>(Window<'fd>);

// SAFETY: every answer is the owned `Window`'s.
#[cfg(unix)]
unsafe impl OpaqueSource for Other<'_> {
    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    fn initially_initialized(&self) -> usize {
        self.0.initially_initialized()
    }
}

// SAFETY: as above.
#[cfg(unix)]
unsafe impl HandleSource for Other<'_> {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        self.0.descriptor()
    }

    fn offset(&self) -> u64 {
        self.0.offset()
    }
}

#[cfg(unix)]
#[test]
fn sets_forward_descriptor_and_offset() {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    type Windows<'fd> = crate::buffer_set![Window<'fd>, Other<'fd>];
    let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
    let (out, err) = (stdout.as_fd(), stderr.as_fd());
    assert_ne!(out.as_raw_fd(), err.as_raw_fd());

    let head = IoBuf::new(Window(out, 4096, 512)).widen::<Windows<'_>, _>();
    assert_eq!(head.source.descriptor().as_raw_fd(), out.as_raw_fd());
    assert_eq!((head.source.offset(), head.capacity()), (4096, 512));

    let tail = IoBuf::new(Other(Window(err, 8192, 64))).widen::<Windows<'_>, _>();
    assert_eq!(tail.source.descriptor().as_raw_fd(), err.as_raw_fd());
    assert_eq!((tail.source.offset(), tail.capacity()), (8192, 64));

    let Err(tail) = tail.narrow::<Window<'_>, _>() else { panic!("an `Other` is no `Window`") };
    let Ok(tail) = tail.narrow::<Other<'_>, _>() else { panic!("an `Other` is an `Other`") };
    assert_eq!(tail.into_source().offset(), 8192);
}
