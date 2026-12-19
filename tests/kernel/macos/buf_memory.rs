use super::*;
use crate::buf::IoBuf;

#[test]
fn iosurface_port_roundtrip_retains_the_mapping() {
    let surface = IoSurface::try_new(4096).expect("surface");
    let port = surface.export_port().expect("send right");
    let imported = IoSurface::from_mach_port(&port).expect("import");
    drop((surface, port));
    let mapping = imported.lock().expect("lock");
    drop(imported);
    // SAFETY: this test is the sole accessor; initialize the entire owned surface.
    unsafe { mapping.as_ptr().as_ptr().write_bytes(0, mapping.capacity()) };
    // SAFETY: every byte is now initialized and no other reader or writer exists.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert_eq!(buffer.fill_from(b"surface"), 7);
    assert_eq!(buffer.as_slice(), b"surface");
    buffer.into_source().into_mapping().finish().expect("unlock");
}

#[test]
fn mach_named_entry_maps_and_preserves_bytes() {
    let entry = MachMemoryEntry::try_new(crate::sys::os::page_size()).expect("entry");
    let mapping = entry.map().expect("map");
    // SAFETY: this fresh anonymous object is zero-filled and no other accessor exists.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert!(buffer.initialized_slice().iter().all(|byte| *byte == 0));
    buffer.fill_from(b"mach");
    drop(buffer);
    // SAFETY: the previous accessor has been dropped and no others exist.
    let mut again = IoBuf::new(unsafe { entry.map().expect("map again").vouch() });
    again.set_len(4);
    assert_eq!(again.as_slice(), b"mach");
}

#[test]
fn apple_memory_refuses_invalid_extents() {
    assert_eq!(IoSurface::try_new(0).expect_err("empty").kind(), ErrorKind::InvalidInput);
    assert_eq!(
        MachMemoryEntry::try_new(1).expect_err("partial page").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(MetalNoCopy::try_new(1).expect_err("partial page").kind(), ErrorKind::InvalidInput);
}

#[test]
#[ignore = "requires a native Metal device"]
fn metal_shared_buffer_keeps_its_storage() {
    let buffer = MetalBuffer::try_shared(4096).expect("Metal buffer");
    let mapping = buffer.map_shared().expect("shared");
    drop(buffer);
    // SAFETY: Metal initializes a fresh shared allocation and there is no GPU work.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert_eq!(buffer.fill_from(b"Metal"), 5);
    assert_eq!(buffer.as_slice(), b"Metal");
}

#[test]
#[ignore = "requires a native Metal device"]
fn metal_no_copy_mapping_retains_the_original_address() {
    let buffer = MetalNoCopy::try_new(crate::sys::os::page_size()).expect("Metal no-copy buffer");
    let original = buffer.buffer.storage.memory.as_ref().expect("owned memory").address;
    let mapping = buffer.buffer().map_shared().expect("shared");
    assert_eq!(mapping.as_ptr(), original);
    drop(buffer);
    // SAFETY: the independently owned mapping retains the zero-filled allocation; no GPU work exists.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert_eq!(buffer.fill_from(b"no copy"), 7);
    assert_eq!(buffer.as_slice(), b"no copy");
}
