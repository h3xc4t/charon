use super::*;
use crate::buf::IoBuf;

#[test]
fn dma_refuses_invalid_extents_before_opening_devices() {
    assert_eq!(
        DmaBuf::allocate(DmaHeap::System, 0).expect_err("empty").kind(),
        ErrorKind::InvalidInput
    );
    let file = MemfdRange::try_new(1).expect("memfd");
    assert_eq!(DmaBuf::export(&file).expect_err("misaligned").kind(), ErrorKind::InvalidInput);
    let file = MemfdRange::try_new(crate::sys::os::page_size()).expect("memfd");
    rustix::fs::fcntl_add_seals(file.descriptor(), SealFlags::WRITE).expect("write seal");
    assert_eq!(DmaBuf::export(&file).expect_err("write sealed").kind(), ErrorKind::InvalidInput);
}

#[test]
#[ignore = "requires /dev/udmabuf"]
fn udmabuf_export_shares_bytes_and_brackets_cpu_access() {
    let page = crate::sys::os::page_size();
    let file = MemfdRange::try_new(page).expect("memfd");
    assert_eq!(rustix::io::pwrite(file.descriptor(), b"charon", 0).expect("write"), 6);
    let dma = DmaBuf::export(&file).expect("udmabuf");
    assert!(!dma.contiguous());
    assert!(
        rustix::io::fcntl_getfd(dma.descriptor())
            .expect("flags")
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
    let mapping = dma.map().expect("map");
    assert_eq!(mapping.cpu_view(), CpuView::Kernel);
    // SAFETY: this test is the sole accessor; the memfd bytes start initialized.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    buffer.set_len(6);
    assert_eq!(buffer.as_slice(), b"charon");
    assert_eq!(buffer.fill_from(b"memory"), 6);
    buffer.into_source().into_mapping().finish().expect("sync END");
    let mut bytes = [0; 6];
    assert_eq!(rustix::io::pread(file.descriptor(), &mut bytes, 0).expect("read"), 6);
    assert_eq!(&bytes, b"memory");
    let duplicate = rustix::io::dup(dma.descriptor()).expect("duplicate");
    // SAFETY: the owned descriptor was duplicated from a genuine DMA-BUF.
    let adopted = unsafe { DmaBuf::from_exported(duplicate) }.expect("adopt");
    drop(dma);
    assert_eq!(adopted.capacity(), page);
    adopted.map().expect("map adopted").finish().expect("sync END");
}

#[test]
#[ignore = "requires access to /dev/dma_heap/system"]
fn dma_heap_system_maps_and_releases() {
    let dma = DmaBuf::allocate(DmaHeap::System, crate::sys::os::page_size()).expect("system heap");
    assert!(!dma.contiguous());
    let mapping = dma.map().expect("map");
    // SAFETY: freshly allocated system heap memory is initialized; no other accessor exists.
    let mut buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert_eq!(buffer.fill_from(b"dma"), 3);
    assert_eq!(buffer.as_slice(), b"dma");
    buffer.into_source().into_mapping().finish().expect("sync END");
}

#[test]
#[ignore = "requires access to a default CMA DMA heap"]
fn dma_heap_cma_maps_and_releases() {
    let dma = DmaBuf::allocate(DmaHeap::Cma, crate::sys::os::page_size()).expect("CMA heap");
    assert!(dma.contiguous());
    dma.map().expect("map").finish().expect("sync END");
}
