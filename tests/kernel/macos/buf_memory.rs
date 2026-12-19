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

#[test]
#[ignore = "requires native Metal GPU execution"]
fn metal_gpu_writes_the_no_copy_allocation() {
    unsafe extern "C" {
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }
    struct Pool(*mut c_void);
    impl Drop for Pool {
        fn drop(&mut self) {
            // SAFETY: this is the current thread's matching autorelease pool.
            unsafe { objc_autoreleasePoolPop(self.0) };
        }
    }
    #[repr(C)]
    struct Range {
        location: usize,
        length: usize,
    }

    // SAFETY: pushes a pool for objects returned by the Objective-C calls below.
    let pool = Pool(unsafe { objc_autoreleasePoolPush() });
    let capacity = crate::sys::os::page_size();
    let buffer = MetalNoCopy::try_new(capacity).expect("no-copy buffer");
    let message: unsafe extern "C" fn() = objc_msgSend;
    // SAFETY: the four selectors below return Objective-C objects and take no explicit arguments.
    let send_object: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
        unsafe { core::mem::transmute(message) };
    // SAFETY: this retained MTLBuffer provides its Metal device.
    let device = unsafe { send_object(buffer.buffer().as_raw().as_ptr(), selector(c"device")) };
    assert!(!device.is_null());
    // SAFETY: the buffer retains its MTLDevice, and newCommandQueue transfers a retained queue.
    let queue = unsafe { send_object(device, selector(c"newCommandQueue")) };
    let queue = ObjcObject(NonNull::new(queue).expect("queue"));
    // SAFETY: the retained queue provides an autoreleased command buffer within the pool.
    let command = unsafe { send_object(queue.0.as_ptr(), selector(c"commandBuffer")) };
    assert!(!command.is_null());
    // SAFETY: the live command buffer provides its autoreleased blit encoder.
    let encoder = unsafe { send_object(command, selector(c"blitCommandEncoder")) };
    assert!(!encoder.is_null());
    // SAFETY: MTLBlitCommandEncoder fillBuffer:range:value: returns void and accepts this ABI.
    let fill: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, Range, u8) =
        unsafe { core::mem::transmute(message) };
    // SAFETY: the no-copy buffer is retained, and the range covers exactly its allocation.
    unsafe {
        fill(
            encoder,
            selector(c"fillBuffer:range:value:"),
            buffer.buffer().as_raw().as_ptr(),
            Range { location: 0, length: capacity },
            0x5a,
        );
    }
    // SAFETY: these encoder and command buffer selectors accept no arguments and return void.
    let send_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
        unsafe { core::mem::transmute(message) };
    // SAFETY: the encoder and command are live and used in the required order.
    unsafe { send_void(encoder, selector(c"endEncoding")) };
    // SAFETY: the command has its encoding ended and is ready to submit.
    unsafe { send_void(command, selector(c"commit")) };
    // SAFETY: the submitted command is live and waiting establishes GPU quiescence.
    unsafe { send_void(command, selector(c"waitUntilCompleted")) };
    // SAFETY: MTLCommandBufferStatus is an NSUInteger returned by the status selector.
    let status: unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize =
        unsafe { core::mem::transmute(message) };
    // SAFETY: the command is still live inside the autorelease pool.
    assert_eq!(unsafe { status(command, selector(c"status")) }, 4, "Metal command completed");
    drop(queue);
    drop(pool);
    let mapping = buffer.buffer().map_shared().expect("map after GPU work");
    // SAFETY: the command completed, foreign retains have been released, and every byte was filled.
    let buffer = IoBuf::new(unsafe { mapping.vouch() });
    assert!(buffer.initialized_slice().iter().all(|&byte| byte == 0x5a));
}
