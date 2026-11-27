use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};

use rustix::io_uring::{
    IoringCqeFlags, IoringEnterFlags, IoringOp, IoringRecvFlags, IoringSqeFlags, io_uring_cqe,
    io_uring_enter, io_uring_params, io_uring_sqe, io_uring_user_data,
};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};
use rustix::net::{AddressFamily, SocketFlags, SocketType, send, socketpair};

use super::*;

struct TestUring {
    fd: OwnedFd,
    sq_map: *mut c_void,
    sq_len: usize,
    cq_map: *mut c_void,
    cq_len: usize,
    entries_map: *mut c_void,
    entries_len: usize,
    sq_mask: u32,
    sq_tail: *const AtomicU32,
    sq_array: *mut u32,
    cq_mask: u32,
    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cqes: *const io_uring_cqe,
    cq_head_val: u32,
}

impl TestUring {
    fn setup() -> Option<Self> {
        let mut params = io_uring_params::default();
        // SAFETY: `params` is a default parameter struct for a probe ring.
        let fd = unsafe { rustix::io_uring::io_uring_setup(8, &mut params) }.ok()?;
        let sq_len = usize::try_from(params.sq_off.array)
            .expect("sq_off")
            .checked_add(
                usize::try_from(params.sq_entries)
                    .expect("sq_entries")
                    .checked_mul(4)
                    .expect("sq_bytes"),
            )
            .expect("sq_len");
        let cq_len = usize::try_from(params.cq_off.cqes)
            .expect("cq_off")
            .checked_add(
                usize::try_from(params.cq_entries)
                    .expect("cq_entries")
                    .checked_mul(size_of::<io_uring_cqe>())
                    .expect("cq_bytes"),
            )
            .expect("cq_len");
        let entries_len = usize::try_from(params.sq_entries)
            .expect("sq_entries")
            .checked_mul(size_of::<io_uring_sqe>())
            .expect("entries_len");
        let sq_map = Self::map_ring(&fd, sq_len, rustix::io_uring::IORING_OFF_SQ_RING);
        let cq_map = Self::map_ring(&fd, cq_len, rustix::io_uring::IORING_OFF_CQ_RING);
        let entries_map = Self::map_ring(&fd, entries_len, rustix::io_uring::IORING_OFF_SQES);

        // SAFETY: kernel-provided SQ ring mask offset inside `sq_map`.
        let sq_mask = unsafe {
            sq_map
                .wrapping_byte_add(usize::try_from(params.sq_off.ring_mask).expect("mask"))
                .cast::<u32>()
                .read()
        };
        // SAFETY: kernel-provided CQ ring mask offset inside `cq_map`.
        let cq_mask = unsafe {
            cq_map
                .wrapping_byte_add(usize::try_from(params.cq_off.ring_mask).expect("cmask"))
                .cast::<u32>()
                .read()
        };
        let sq_tail = sq_map
            .wrapping_byte_add(usize::try_from(params.sq_off.tail).expect("tail"))
            .cast::<AtomicU32>();
        let sq_array = sq_map
            .wrapping_byte_add(usize::try_from(params.sq_off.array).expect("arr"))
            .cast::<u32>();
        let cq_head = cq_map
            .wrapping_byte_add(usize::try_from(params.cq_off.head).expect("chead"))
            .cast::<AtomicU32>();
        let cq_tail = cq_map
            .wrapping_byte_add(usize::try_from(params.cq_off.tail).expect("ctail"))
            .cast::<AtomicU32>();
        let cqes = cq_map
            .wrapping_byte_add(usize::try_from(params.cq_off.cqes).expect("cqes"))
            .cast::<io_uring_cqe>();

        Some(Self {
            fd,
            sq_map,
            sq_len,
            cq_map,
            cq_len,
            entries_map,
            entries_len,
            sq_mask,
            sq_tail,
            sq_array,
            cq_mask,
            cq_head,
            cq_tail,
            cqes,
            cq_head_val: 0,
        })
    }

    fn map_ring(fd: &OwnedFd, len: usize, offset: u64) -> *mut c_void {
        // SAFETY: fresh shared mapping of a kernel io_uring offset.
        unsafe {
            mmap(
                core::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED | MapFlags::POPULATE,
                fd,
                offset,
            )
        }
        .expect("ring mmap")
    }

    fn submit_sqe(&self, sqe: io_uring_sqe) {
        // SAFETY: `sq_tail` points into the live SQ ring mapping.
        let tail_ref = unsafe { &*self.sq_tail };
        let tail = tail_ref.load(AtomicOrdering::Relaxed);
        let idx = usize::try_from(tail & self.sq_mask).expect("idx");
        // SAFETY: `idx` is masked to `sq_entries` in `entries_map`.
        unsafe { self.entries_map.cast::<io_uring_sqe>().wrapping_add(idx).write(sqe) };
        // SAFETY: `idx` is masked to `sq_entries` in `sq_array`.
        unsafe {
            self.sq_array.wrapping_add(idx).write(u32::try_from(idx).expect("u32"));
        }
        tail_ref.store(tail.wrapping_add(1), AtomicOrdering::Release);
        // SAFETY: submits the prepared SQE on `self.fd`.
        unsafe { io_uring_enter(&self.fd, 1, 0, IoringEnterFlags::empty()) }.expect("submit");
    }

    fn wait_cqe(&mut self) -> io_uring_cqe {
        // SAFETY: waits for one CQE to become visible on `self.fd`.
        unsafe { io_uring_enter(&self.fd, 0, 1, IoringEnterFlags::GETEVENTS) }.expect("wait cqe");
        // SAFETY: `cq_tail` points into the live CQ ring mapping.
        let tail = unsafe { &*self.cq_tail }.load(AtomicOrdering::Acquire);
        assert_ne!(self.cq_head_val, tail);
        let idx = usize::try_from(self.cq_head_val & self.cq_mask).expect("cidx");
        // SAFETY: kernel published `self.cq_head_val` before advancing `cq_tail`.
        let cqe = unsafe { self.cqes.wrapping_add(idx).read() };
        self.cq_head_val = self.cq_head_val.wrapping_add(1);
        // SAFETY: `cq_head` points into the live CQ ring mapping.
        unsafe { &*self.cq_head }.store(self.cq_head_val, AtomicOrdering::Release);
        cqe
    }
}

impl Drop for TestUring {
    fn drop(&mut self) {
        // SAFETY: `sq_map` came from `mmap` with `sq_len`.
        unsafe { munmap(self.sq_map, self.sq_len) }.ok();
        // SAFETY: `cq_map` came from `mmap` with `cq_len`.
        unsafe { munmap(self.cq_map, self.cq_len) }.ok();
        // SAFETY: `entries_map` came from `mmap` with `entries_len`.
        unsafe { munmap(self.entries_map, self.entries_len) }.ok();
    }
}

#[test]
fn kernel_pbuf_ring_registers_receives_multishot_recycles_and_unregisters() {
    let Some(mut ring) = TestUring::setup() else {
        return;
    };
    let mut pbuf = match KernelPbufRing::register(ring.fd.as_fd(), 1, 4, 256) {
        Ok(pbuf) => pbuf,
        Err(err)
            if err.kind() == ErrorKind::InvalidInput || err.kind() == ErrorKind::Unsupported =>
        {
            return;
        }
        Err(err) => panic!("RegisterPbufRing failed unexpectedly: {err}"),
    };
    assert_eq!(pbuf.bgid(), 1);
    assert_eq!(pbuf.capacity(), 4);
    assert_eq!(pbuf.buf_size(), 256);
    assert_eq!(pbuf.ring_tail(), 4);
    assert_eq!(pbuf.available_count(), 4);
    assert!(!pbuf.is_disarmed());

    let (tx, rx) = socketpair(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)
        .expect("socketpair");

    let mut sqe = io_uring_sqe { opcode: IoringOp::Recv, ..Default::default() };
    sqe.fd = rx.as_raw_fd();
    sqe.flags = IoringSqeFlags::BUFFER_SELECT;
    sqe.ioprio.recv_flags = IoringRecvFlags::MULTISHOT;
    sqe.buf.buf_group = 1;
    sqe.user_data = io_uring_user_data::from_u64(0xCAFE);
    ring.submit_sqe(sqe);

    // Send 6 small chunks across the 4-entry ring, dropping each `StreamBuf`
    // immediately so recycling keeps the ring replenished past capacity=4.
    for step in 0_u8..6 {
        let msg = [b'a' + step; 5];
        assert_eq!(send(&tx, &msg, rustix::net::SendFlags::empty()).expect("send"), 5);
        let cqe = ring.wait_cqe();
        assert_eq!(cqe.user_data.u64_(), 0xCAFE);
        assert_eq!(cqe.res, 5);
        assert!(cqe.flags.contains(IoringCqeFlags::MORE));
        let bid = cqe_buffer_id(cqe.flags).expect("kernel selected buffer");
        // SAFETY: kernel completed writing 5 bytes into `bid`.
        let leased = unsafe { pbuf.checkout(bid, 5) }.expect("checkout");
        let buf = StreamBuf::from_leased(leased);
        assert_eq!(buf.as_slice(), &msg);
        assert_eq!(pbuf.leased_count(), 1);
        let tail_before = pbuf.ring_tail();
        drop(buf);
        assert_eq!(pbuf.leased_count(), 0);
        assert_eq!(pbuf.ring_tail(), tail_before.wrapping_add(1));
    }

    drop(tx);
    let eof = ring.wait_cqe();
    assert_eq!(eof.res, 0);
    assert!(!eof.flags.contains(IoringCqeFlags::MORE));
    assert_eq!(cqe_buffer_id(eof.flags), None);

    pbuf.unregister(ring.fd.as_fd()).expect("unregister");
    assert!(pbuf.is_disarmed());
}

#[test]
fn kernel_pbuf_ring_exhaustion_yields_enobufs_and_drop_replenishes_for_rearm() {
    let Some(mut ring) = TestUring::setup() else {
        return;
    };
    let mut pbuf = match KernelPbufRing::register(ring.fd.as_fd(), 2, 2, 64) {
        Ok(pbuf) => pbuf,
        Err(err)
            if err.kind() == ErrorKind::InvalidInput || err.kind() == ErrorKind::Unsupported =>
        {
            return;
        }
        Err(err) => panic!("RegisterPbufRing failed unexpectedly: {err}"),
    };

    let (tx, rx) = socketpair(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)
        .expect("socketpair");

    let arm_multishot = |ring: &TestUring, user_data: u64| {
        let mut sqe = io_uring_sqe { opcode: IoringOp::Recv, ..Default::default() };
        sqe.fd = rx.as_raw_fd();
        sqe.flags = IoringSqeFlags::BUFFER_SELECT;
        sqe.ioprio.recv_flags = IoringRecvFlags::MULTISHOT;
        sqe.buf.buf_group = 2;
        sqe.user_data = io_uring_user_data::from_u64(user_data);
        ring.submit_sqe(sqe);
    };
    arm_multishot(&ring, 1);

    // Hold both buffers simultaneously so the 2-entry ring becomes exhausted.
    assert_eq!(send(&tx, b"one", rustix::net::SendFlags::empty()).expect("send 1"), 3);
    let cqe1 = ring.wait_cqe();
    assert_eq!(cqe1.res, 3);
    let bid1 = cqe_buffer_id(cqe1.flags).expect("bid1");
    // SAFETY: kernel completed writing 3 bytes into `bid1`.
    let buf1 = StreamBuf::from_leased(unsafe { pbuf.checkout(bid1, 3) }.expect("chk1"));

    assert_eq!(send(&tx, b"two", rustix::net::SendFlags::empty()).expect("send 2"), 3);
    let cqe2 = ring.wait_cqe();
    assert_eq!(cqe2.res, 3);
    let bid2 = cqe_buffer_id(cqe2.flags).expect("bid2");
    // SAFETY: kernel completed writing 3 bytes into `bid2`.
    let buf2 = StreamBuf::from_leased(unsafe { pbuf.checkout(bid2, 3) }.expect("chk2"));
    assert_eq!(pbuf.available_count(), 0);

    // A 3rd send while all buffers are leased triggers `-ENOBUFS` with `!F_MORE`.
    assert_eq!(send(&tx, b"tri", rustix::net::SendFlags::empty()).expect("send 3"), 3);
    if cqe2.flags.contains(IoringCqeFlags::MORE) {
        let enobufs = ring.wait_cqe();
        assert_eq!(enobufs.res, -libc::ENOBUFS);
        assert!(!enobufs.flags.contains(IoringCqeFlags::MORE));
        assert_eq!(cqe_buffer_id(enobufs.flags), None);
    }

    // Dropping both `StreamBuf`s replenishes the ring so re-arming receives `"tri"`.
    assert_eq!(buf1.as_slice(), b"one");
    assert_eq!(buf2.as_slice(), b"two");
    drop((buf1, buf2));
    assert_eq!(pbuf.available_count(), 2);

    arm_multishot(&ring, 2);
    let cqe3 = ring.wait_cqe();
    assert_eq!(cqe3.user_data.u64_(), 2);
    assert_eq!(cqe3.res, 3);
    let bid3 = cqe_buffer_id(cqe3.flags).expect("bid3");
    // SAFETY: kernel completed writing 3 bytes into `bid3`.
    let buf3 = StreamBuf::from_leased(unsafe { pbuf.checkout(bid3, 3) }.expect("chk3"));
    assert_eq!(buf3.as_slice(), b"tri");
    drop(buf3);

    pbuf.unregister(ring.fd.as_fd()).expect("unregister");
}

#[test]
fn kernel_pbuf_ring_handles_errors_and_leaks_safely_if_unregister_fails() {
    let Some(ring) = TestUring::setup() else {
        return;
    };

    let mut pbuf = match KernelPbufRing::register(ring.fd.as_fd(), 3, 4, 128) {
        Ok(pbuf) => pbuf,
        Err(err)
            if err.kind() == ErrorKind::InvalidInput || err.kind() == ErrorKind::Unsupported =>
        {
            return;
        }
        Err(err) => panic!("RegisterPbufRing failed unexpectedly: {err}"),
    };
    let dup = KernelPbufRing::register(ring.fd.as_fd(), 3, 4, 128).unwrap_err();
    assert_eq!(dup.kind(), ErrorKind::AlreadyExists);

    // Unregistering against a non-io_uring fd fails and leaves `disarmed == false`.
    let (pipe_r, _pipe_w) = std::io::pipe().expect("pipe");
    assert!(pbuf.unregister(pipe_r.as_fd()).is_err());
    assert!(!pbuf.is_disarmed());

    // Verify manual `acquire_raw` + `recycle` works cleanly too.
    pbuf.acquire_raw(2).expect("acquire");
    assert!(pbuf.is_leased(2));
    pbuf.recycle(2).expect("recycle");
    assert!(!pbuf.is_leased(2));
    assert_eq!(pbuf.ring_tail(), 5);

    // Dropping while `!disarmed` intentionally keeps memory mapped rather
    // than unmapping pages the kernel still references.
    let probe_ptr = pbuf.test_buf_ptr(0).expect("buf 0");
    drop(pbuf);
    // SAFETY: `KernelPbufRing::drop` kept the backing slab mapped when `!disarmed`.
    assert_eq!(unsafe { probe_ptr.as_ptr().read() }, 0);
}
