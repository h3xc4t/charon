```
# #[cfg(unix)] {
use std::fs::File;
use std::os::fd::AsFd;
use charon::buf::{HandleSource, IoBuf, OpaqueSource};
use charon::op::BorrowedDescriptor;

/// A window of a file this value keeps open.
struct FileRange { file: File, offset: u64, len: usize }
// SAFETY: (sketch) the value owns the file, so the descriptor stays
// open and names the same file; the range never changes.
unsafe impl OpaqueSource for FileRange {
    fn capacity(&self) -> usize { self.len }
    fn initially_initialized(&self) -> usize { self.len }
}
// SAFETY: as above.
unsafe impl HandleSource for FileRange {
    fn descriptor(&self) -> BorrowedDescriptor<'_> { self.file.as_fd() }
    fn offset(&self) -> u64 { self.offset }
}
# }
```
