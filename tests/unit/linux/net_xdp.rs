use super::*;

#[test]
fn descriptors_outside_the_receive_memory_are_refused() {
    assert_eq!(place(256, 60, 4), Some(256..316));
    assert_eq!(place(3 * 4096 + 256, 3840, 4), Some(12544..16384));
    assert_eq!(place(256, 3841, 4), None, "into the next frame");
    assert_eq!(place(4 * 4096, 1, 4), None, "a transmit frame");
    assert_eq!(place(u64::MAX, 1, 4), None);
    assert_eq!(place(0, u32::MAX, 4), None);
}

#[test]
fn an_address_in_a_chunk_names_its_start() {
    assert_eq!([0, 256, 4095, 4096, 3 * 4096 + 256].map(chunk_of), [0, 0, 0, 4096, 12288]);
}
