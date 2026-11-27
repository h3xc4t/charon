use super::*;

/// Lines the solver takes: enough for a gap, an overlap and a
/// mapping of anyone else's.
const LINES: usize = 3;

/// Whatever mappings it is fed, in any order: if the cover says
/// intact, every address of the range lies in a mapping that was
/// ours. A false yes would let a later map land on someone else's
/// memory.
#[kani::proof]
#[kani::unwind(4)]
fn intact_means_every_address_is_ours() {
    let (start, end): (usize, usize) = (kani::any(), kani::any());
    kani::assume(start < end);
    let mut cover = Cover { next: start, end, name: [0; Tag::NAME_LEN], broken: false };
    let entries: [(usize, usize, bool); LINES] = kani::any();
    for &(from, to, ours) in &entries {
        kani::assume(from < to);
        cover.add(from, to, ours);
    }
    let address: usize = kani::any();
    kani::assume(start <= address && address < end);
    if cover.intact() {
        let covered =
            entries.iter().any(|&(from, to, ours)| ours && from <= address && address < to);
        assert!(covered);
    }
}
