use super::*;

#[cfg(target_os = "linux")]
#[kani::proof]
fn load_map_slot_offset_is_aligned_and_in_bounds() {
    let info = BpfMapInfo {
        map_type: kani::any(),
        key_size: kani::any(),
        value_size: kani::any(),
        max_entries: kani::any(),
        map_flags: kani::any(),
        ..BpfMapInfo::default()
    };
    let shard_index: u32 = kani::any();
    if let Ok(offset) = info.validate_load_map(shard_index) {
        assert_eq!(info.map_type, 2);
        assert_eq!(info.key_size, 4);
        assert_eq!(info.value_size, 4);
        assert_ne!(info.map_flags & (1 << 10), 0);
        assert!(shard_index < info.max_entries);
        assert_eq!(offset % align_of::<core::sync::atomic::AtomicU32>(), 0);
        let slot_end = offset.checked_add(size_of::<u32>()).expect("fits");
        let total = crate::num::usize_from(info.max_entries).checked_mul(8);
        assert!(total.is_some_and(|t| slot_end <= t));
    }
}

#[cfg(target_os = "linux")]
#[kani::proof]
fn sockarray_validation_enforces_abi_and_bounds() {
    let info = BpfMapInfo {
        map_type: kani::any(),
        key_size: kani::any(),
        value_size: kani::any(),
        max_entries: kani::any(),
        map_flags: kani::any(),
        ..BpfMapInfo::default()
    };
    let shard_index: u32 = kani::any();
    if let Ok(kind) = info.validate_sockarray(shard_index) {
        assert_eq!(info.map_type, 20);
        assert_eq!(info.key_size, 4);
        assert!(shard_index < info.max_entries);
        match kind {
            SockArrayValueKind::Fd32 => assert_eq!(info.value_size, 4),
            SockArrayValueKind::Fd64 => assert_eq!(info.value_size, 8),
        }
    }
}
