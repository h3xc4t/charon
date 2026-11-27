use super::{MAX_SCATTER_PAGES, scatter_extend};

/// Whatever `scatter_extend` accepts is whole pages at a page boundary
/// and keeps the list within [`MAX_SCATTER_PAGES`]; it adds exactly the
/// member's pages; and it accepts every such member (no false refusal).
/// Any address, length and starting count; page sizes are the powers of
/// two up to 64 KiB (every page size the targets use), which keeps the
/// solver's division by a symbolic page tractable.
#[kani::proof]
fn scatter_extend_accepts_only_whole_pages_within_the_limit() {
    let shift: u32 = kani::any();
    kani::assume(shift <= 16);
    let page = 1_usize << shift;
    let mask = page - 1;
    let so_far: usize = kani::any();
    let addr: usize = kani::any();
    let len: usize = kani::any();
    let fits = addr & mask == 0
        && len & mask == 0
        && so_far <= MAX_SCATTER_PAGES
        && (len >> shift) <= MAX_SCATTER_PAGES - so_far;
    match scatter_extend(page, so_far, addr, len) {
        Some(total) => {
            assert!(fits);
            assert!(total == so_far + (len >> shift));
        }
        None => assert!(!fits),
    }
}
