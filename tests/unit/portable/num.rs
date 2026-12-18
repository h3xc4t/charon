use super::*;

#[test]
fn conversions() {
    assert_eq!(usize_from(u32::MAX), 4_294_967_295);
}

#[test]
fn splits_into_halves() {
    assert_eq!(split_u64(0x1234_5678_9ABC_DEF0), (0x9ABC_DEF0, 0x1234_5678));
    assert_eq!(split_u64(u64::MAX), (u32::MAX, u32::MAX));
    assert_eq!(split_u64(0), (0, 0));
}

#[test]
fn rounds_up_to_millis() {
    use core::time::Duration;
    let ms = Duration::from_millis;
    assert_eq!(round_up_to_millis(Duration::ZERO), ms(1));
    assert_eq!(round_up_to_millis(Duration::from_micros(500)), ms(1));
    assert_eq!(round_up_to_millis(ms(5)), ms(5));
    assert_eq!(round_up_to_millis(Duration::from_nanos(1_000_000_001)), ms(1001));
    assert_eq!(round_up_to_millis(Duration::from_secs(2)), ms(2000));
    assert_eq!(round_up_to_millis(Duration::MAX), Duration::MAX);
}

#[test]
fn element_index_accepts_only_exact_elements() {
    assert_eq!(element_index(1000, 1000, 32, 4), Some(0));
    assert_eq!(element_index(1000, 1096, 32, 4), Some(3));
    assert_eq!(element_index(1000, 1128, 32, 4), None, "past the end");
    assert_eq!(element_index(1000, 1010, 32, 4), None, "inside an element");
    assert_eq!(element_index(1000, 999, 32, 4), None, "before the array");
    assert_eq!(element_index(1000, 1000, 0, 4), None, "zero-sized");
}

#[test]
fn page_span_takes_whole_pages_and_rounds_out_only_when_asked() {
    // Whole pages pass either way.
    assert_eq!(page_span(0x2000, 0x2000, 0x1000, false), Some((0x2000, 0x2000)));
    assert_eq!(page_span(0x2000, 0x2000, 0x1000, true), Some((0x2000, 0x2000)));
    // Part of a page: refused, or the page it touches.
    assert_eq!(page_span(0x2010, 0x20, 0x1000, false), None);
    assert_eq!(page_span(0x2010, 0x20, 0x1000, true), Some((0x2000, 0x1000)));
    // Across a page boundary: both pages.
    assert_eq!(page_span(0x2ff0, 0x20, 0x1000, true), Some((0x2000, 0x2000)));
    // Empty, past the address space, or over `u32::MAX` bytes.
    assert_eq!(page_span(0x2000, 0, 0x1000, true), None);
    assert_eq!(page_span(usize::MAX - 0x10, 0x8, 0x1000, true), None);
    assert_eq!(
        page_span(0, usize::try_from(u64::from(u32::MAX) + 1).unwrap_or(usize::MAX), 0x1000, true),
        None
    );
}
