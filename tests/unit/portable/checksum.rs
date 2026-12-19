use super::*;

#[test]
fn standard_kat_vectors() {
    let check = b"123456789";

    let c32 = checksum(ChecksumAlgorithm::Crc32, check);
    assert_eq!(c32.algorithm(), ChecksumAlgorithm::Crc32);
    assert_eq!(c32.as_u32(), Some(0xcbf4_3926));
    assert_eq!(c32.as_u64(), 0xcbf4_3926);

    let c32c = checksum(ChecksumAlgorithm::Crc32c, check);
    assert_eq!(c32c.algorithm(), ChecksumAlgorithm::Crc32c);
    assert_eq!(c32c.as_u32(), Some(0xe306_9283));
    assert_eq!(c32c.as_u64(), 0xe306_9283);

    let a32 = checksum(ChecksumAlgorithm::Adler32, b"Wikipedia");
    assert_eq!(a32.algorithm(), ChecksumAlgorithm::Adler32);
    assert_eq!(a32.as_u32(), Some(0x11e6_0398));
    assert_eq!(a32.as_u64(), 0x11e6_0398);

    // RFC 1950 empty Adler-32 is 1; IEEE CRC-32 & CRC-32C empty is 0.
    assert_eq!(checksum(ChecksumAlgorithm::Crc32, b"").as_u32(), Some(0));
    assert_eq!(checksum(ChecksumAlgorithm::Crc32c, b"").as_u32(), Some(0));
    assert_eq!(checksum(ChecksumAlgorithm::Adler32, b"").as_u32(), Some(1));
}

#[test]
fn xxhash_and_xxh3_vectors_and_seeds() {
    // Official xxHash64 / XXH3_64 reference empty & sanity vectors (seed 0).
    let xxh64_empty = checksum(ChecksumAlgorithm::XxHash64 { seed: 0 }, b"");
    assert_eq!(xxh64_empty.as_u32(), None);
    assert_eq!(xxh64_empty.as_u64(), 0xef46_db37_51d8_e999);

    let xxh3_empty = checksum(ChecksumAlgorithm::Xxh3_64 { seed: 0 }, b"");
    assert_eq!(xxh3_empty.as_u32(), None);
    assert_eq!(xxh3_empty.as_u64(), 0x2d06_8005_38d3_94c2);

    // Distinct seeds produce distinct outputs; identical inputs reproduce identically.
    let mut payload = crate::fallible::vec(4096).expect("alloc");
    for i in 0..4096_usize {
        payload.push(u8::try_from(i & 0xff).expect("byte"));
    }
    let s0 = checksum(ChecksumAlgorithm::XxHash64 { seed: 0 }, &payload);
    let s1 = checksum(ChecksumAlgorithm::XxHash64 { seed: 1 }, &payload);
    assert_eq!(s0, checksum(ChecksumAlgorithm::XxHash64 { seed: 0 }, &payload));
    assert_ne!(s0, s1);

    let h0 = checksum(ChecksumAlgorithm::Xxh3_64 { seed: 0 }, &payload);
    let h1 = checksum(ChecksumAlgorithm::Xxh3_64 { seed: 42 }, &payload);
    assert_eq!(h0, checksum(ChecksumAlgorithm::Xxh3_64 { seed: 0 }, &payload));
    assert_ne!(h0, h1);
}
