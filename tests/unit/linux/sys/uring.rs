use super::*;

#[cfg(charon_hazmat)]
#[test]
fn mixed_width_staging_keeps_all_bytes_and_filters_failed_padding() {
    use arbitrary_int::u24;
    use rustix::event::{EventfdFlags, eventfd};

    let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd");
    let Ok(mut driver) = Driver::new(4, 0, 0, 0, 0, wake.as_fd()) else {
        return;
    };
    // Exercise staging on older kernels too. This ring has no SQPOLL
    // and the test withdraws each wide command before the next enter.
    driver.ring.mixed_sqe = true;
    *driver.opcodes.get_mut(usize::from(OP_URING_CMD128)).expect("opcode index") = true;
    let target = Target { descriptor: wake.as_fd(), registered: None };
    let cmd: [u8; 80] =
        core::array::from_fn(|i| u8::try_from(i).expect("payload offset").wrapping_add(1));
    let request = Request::RawUringCmd {
        target,
        cmd_op: 0,
        cmd: crate::sys::fcntl::UringPayload::Wide(cmd),
        buf: None,
    };
    let cookie = CompletionCookie::for_slot(SyscallOpKind::RawUringCmd, u24::new(1), 0);
    let start = driver.ring.sq_tail().load(Ordering::Relaxed);
    assert_ne!(start & driver.ring.sq_mask, driver.ring.sq_mask);
    assert_wide_staging(&mut driver, &request, cookie, &cmd, false);

    // Advance the producer with pointer-free NOPs until the next
    // wide entry needs padding. Neither test command enters the kernel.
    while driver.ring.sq_tail().load(Ordering::Relaxed) & driver.ring.sq_mask != driver.ring.sq_mask
    {
        let nop = io_uring_sqe { opcode: IoringOp::Nop, ..io_uring_sqe::default() };
        // SAFETY: the SQE has no pointers.
        unsafe { driver.ring.push(nop) }.expect("advance SQ");
    }
    assert_wide_staging(&mut driver, &request, cookie, &cmd, true);
}

#[cfg(charon_hazmat)]
#[expect(clippy::expect_used, reason = "an 80-byte command always splits at 16")]
fn assert_wide_staging(
    driver: &mut Driver<'_>,
    request: &Request<'_>,
    cookie: CompletionCookie,
    cmd: &[u8; 80],
    padded: bool,
) {
    let start = driver.ring.sq_tail().load(Ordering::Relaxed);
    core::assert_matches!(driver.stage(cookie, request), Start::Accepted);
    let ring = &driver.ring;
    let command = start.wrapping_add(u32::from(padded));
    assert_eq!(ring.sq_tail().load(Ordering::Relaxed), command.wrapping_add(2));
    let first = ring.sqes.wrapping_add(usize_from(command & ring.sq_mask)).cast::<u8>();
    let second = ring.sqes.wrapping_add(usize_from(command.wrapping_add(1) & ring.sq_mask));
    // SAFETY: these bytes were initialized by stage. The command has
    // not been submitted and its opcode must be read as a raw byte.
    let opcode = unsafe { first.read() };
    // SAFETY: the first slot's 16 command bytes are initialized.
    let first_cmd = unsafe {
        first
            .wrapping_add(core::mem::offset_of!(io_uring_sqe, addr3_or_cmd))
            .cast::<[u8; 16]>()
            .read()
    };
    // SAFETY: stage initialized the entire second slot as bytes.
    let second_cmd = unsafe { second.cast::<[u8; 64]>().read() };
    let (expected_first, expected_second) = cmd.split_first_chunk::<16>().expect("payload");
    assert_eq!(opcode, OP_URING_CMD128);
    assert_eq!(&first_cmd, expected_first);
    assert_eq!(&second_cmd, expected_second);

    ring.unstage(start);
    if padded {
        let padding = ring.sqes.wrapping_add(usize_from(start & ring.sq_mask));
        // SAFETY: stage initialized the padding as an ordinary NOP SQE.
        let padding = unsafe { padding.read() };
        let mut events = VecDeque::new();
        driver.on_cqe(
            &mut events,
            padding.user_data.u64_(),
            Errno::ACCESS.raw_os_error().saturating_neg(),
            IoringCqeFlags::empty(),
        );
        assert!(events.is_empty(), "padding failure reached the engine");
        assert_eq!(padding.user_data.u64_(), CompletionCookie::internal(PADDING).raw_value());
    }
}

/// The command number goes in `cmd_op`, the 16 command bytes in the
/// kernel's `cmd` area (`addr3` and the pad after it) in order, and the
/// buffer in `addr` and `len`.
#[test]
fn uring_cmd_entries_place_every_field() {
    let file = std::fs::File::open("/dev/null").expect("open");
    let target = Target { descriptor: std::os::fd::AsFd::as_fd(&file), registered: None };
    let mut memory = [0_u8; 4];
    let buf = RawBuf::new(NonNull::from(&mut memory).cast(), memory.len());
    let cmd: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).expect("small").wrapping_add(1));
    let mut sqe = io_uring_sqe::default();
    set_uring_cmd(&mut sqe, target, 0xdead_beef, cmd, Some(buf));
    assert_eq!(sqe.opcode, IoringOp::UringCmd);
    assert_eq!(sqe.fd, file.as_raw_fd());
    // SAFETY: plain integers, written above (also for the reads below).
    let cmd_op = unsafe { sqe.off_or_addr2.cmd_op.cmd_op };
    // SAFETY: as above.
    let addr = unsafe { sqe.addr_or_splice_off_in.addr };
    // SAFETY: as above.
    let len = unsafe { sqe.len.len };
    // SAFETY: as above.
    let area = unsafe { sqe.addr3_or_cmd.addr3 };
    assert_eq!(cmd_op, 0xdead_beef);
    assert_eq!(addr.ptr, NonNull::from(&mut memory).cast::<c_void>().as_ptr());
    assert_eq!(len, 4);
    let mut bytes = area.addr3.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&area.__pad2[0].to_ne_bytes());
    assert_eq!(bytes, cmd);
}
