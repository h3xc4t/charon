use super::*;

const ONE: NonZeroU32 = NonZeroU32::MIN;
const TWO: NonZeroU32 = ONE.saturating_add(1);

#[expect(clippy::expect_used, reason = "constant valid test granule order")]
const fn order() -> GranuleOrder {
    GranuleOrder::new(16).expect("64 KiB granules")
}

#[expect(clippy::expect_used, reason = "test fixture file must be valid")]
fn blocks(memory: &CpuMemory) -> i64 {
    rustix::fs::fstat(&memory.file).expect("stat").st_blocks
}

#[expect(clippy::expect_used, reason = "test expects admission for these operations")]
fn complete(
    memory: &mut CpuMemory,
    first: u32,
    count: NonZeroU32,
    op: CpuOperation<'_>,
) -> TerminalOutcome {
    memory.submit(first, count, op).expect("submit").complete()
}

#[expect(clippy::expect_used, reason = "a supported kernel must admit the test reservation")]
fn fixture(count: u32) -> Option<CpuMemory> {
    if !sys::os::names() || !sys::os::populates() {
        assert!(matches!(
            CpuMemory::new(order(), count),
            Err(error) if error.kind() == ErrorKind::Unsupported && error.os_code() == 0
        ));
        return None;
    }
    Some(CpuMemory::new(order(), count).expect("reserve"))
}

#[test]
fn sparse_native_holes_visibility_cancellation_and_rebind() {
    use CpuOperation::*;
    let Some(mut memory) = fixture(4) else { return };
    let len = 2 * order().bytes();
    let transferred = TerminalOutcome::Completed(u32::try_from(len).expect("len"));
    let first = vec![0x4a; len];
    let second = vec![0x95; len];
    let mut read = vec![0; len];
    assert_eq!(blocks(&memory), 0);
    assert_eq!(
        memory.submit(1, TWO, Bind).expect("stage").cancel(),
        TerminalOutcome::Canceled(CancelEffect::NoEffect)
    );
    assert_eq!(blocks(&memory), 0);
    assert_eq!(complete(&mut memory, 1, TWO, Bind), TerminalOutcome::Completed(0));
    assert_eq!(blocks(&memory), i64::try_from(len / 512).expect("bound blocks"));
    assert_eq!(memory.submit(0, TWO, Bind).expect_err("overlap").kind(), ErrorKind::InvalidInput);
    assert_eq!(memory.submit(3, TWO, Bind).expect_err("outside").kind(), ErrorKind::InvalidInput);
    assert_eq!(
        memory.submit(1, TWO, HostRead(&mut read)).expect_err("uninitialized").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        memory.submit(1, TWO, HostWriteAll(&first[..len - 1])).expect_err("short").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(complete(&mut memory, 1, TWO, HostWriteAll(&first)), transferred);
    assert_eq!(
        memory.submit(1, TWO, DeviceRead(&mut read)).expect_err("unflushed").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(memory.submit(1, TWO, Unbind).expect_err("dirty").kind(), ErrorKind::InvalidInput);
    drop(memory.submit(1, TWO, Flush).expect("stage flush"));
    assert_eq!(
        memory.submit(1, TWO, DeviceRead(&mut read)).expect_err("dropped flush").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(complete(&mut memory, 1, TWO, Flush), TerminalOutcome::Completed(0));
    assert_eq!(complete(&mut memory, 1, TWO, DeviceRead(&mut read)), transferred);
    assert_eq!(read, first);
    assert_eq!(complete(&mut memory, 1, TWO, DeviceWriteAll(&second)), transferred);
    assert_eq!(
        memory.submit(1, TWO, HostRead(&mut read)).expect_err("stale host").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(complete(&mut memory, 1, TWO, Invalidate), TerminalOutcome::Completed(0));
    assert_eq!(complete(&mut memory, 1, TWO, HostRead(&mut read)), transferred);
    assert_eq!(read, second);
    assert_eq!(complete(&mut memory, 1, ONE, Unbind), TerminalOutcome::Completed(0));
    assert_eq!(blocks(&memory), i64::try_from(order().bytes() / 512).expect("remaining blocks"));
    assert_eq!(
        memory.submit(1, TWO, HostRead(&mut read)).expect_err("hole").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(complete(&mut memory, 1, ONE, Bind), TerminalOutcome::Completed(0));
    assert_eq!(
        memory
            .submit(1, ONE, HostRead(&mut read[..order().bytes()]))
            .expect_err("rebound uninitialized")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(complete(&mut memory, 1, TWO, Unbind), TerminalOutcome::Completed(0));
    assert_eq!(blocks(&memory), 0);
}

#[test]
fn sparse_failed_native_write_poison_is_local() {
    use CpuOperation::*;
    let Some(mut memory) = fixture(3) else { return };
    assert_eq!(complete(&mut memory, 0, TWO, Bind), TerminalOutcome::Completed(0));
    // Reopen the private file read-only to force an actual positional-write
    // failure without altering the mappings the reservation owns.
    let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&memory.file));
    memory.file = std::fs::File::open(path).expect("read-only alias").into();
    let bytes = vec![1; order().bytes()];
    let outcome = complete(&mut memory, 0, ONE, DeviceWriteAll(&bytes));
    assert!(
        matches!(outcome, TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain } if error.kind() == ErrorKind::BadDescriptor)
    );
    assert_eq!(memory.table[0], Granule::Poisoned);
    assert_eq!(memory.table[1], Granule::Stable(Stable::Uninitialized));
    assert_eq!(memory.table[2], Granule::Stable(Stable::Unbound));
    assert_eq!(
        memory
            .submit(0, TWO, HostWriteAll(&vec![1; 2 * order().bytes()]))
            .expect_err("poisoned")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        memory
            .submit(1, ONE, DeviceRead(&mut vec![0; order().bytes()]))
            .expect_err("uninitialized")
            .kind(),
        ErrorKind::InvalidInput
    );
    let transferred = u32::try_from(bytes.len()).expect("len");
    assert_eq!(
        complete(&mut memory, 1, ONE, HostWriteAll(&bytes)),
        TerminalOutcome::Completed(transferred)
    );
    // Drop releases the known mappings even after a visibility failure.
    assert_eq!(
        memory.reservation.core.state(0),
        Some(crate::vm::Granule::Backed(crate::vm::Backing::File))
    );
}

#[test]
#[expect(clippy::mem_forget, reason = "verify a deliberately leaked staging token")]
fn sparse_forgotten_staging_holds_span() {
    let Some(mut memory) = fixture(3) else { return };
    core::mem::forget(memory.submit(1, TWO, CpuOperation::Bind).expect("stage"));
    assert_eq!(
        memory.submit(0, TWO, CpuOperation::Bind).expect_err("busy").kind(),
        ErrorKind::Busy
    );
    assert_eq!(complete(&mut memory, 0, ONE, CpuOperation::Bind), TerminalOutcome::Completed(0));
    assert_eq!(blocks(&memory), i64::try_from(order().bytes() / 512).expect("one bound granule"));
}

#[test]
fn sparse_failed_native_flush_poison_is_local() {
    // Seccomp applies only to this short-lived thread. Deny msync with EIO
    // to exercise the exact production flush syscall and terminal path.
    std::thread::scope(|scope| {
        std::thread::Builder::new().spawn_scoped(scope, || {
            let Some(mut memory) = fixture(2) else { return };
            assert_eq!(complete(&mut memory, 0, TWO, CpuOperation::Bind), TerminalOutcome::Completed(0));
            let bytes = vec![2; 2 * order().bytes()];
            assert_eq!(complete(&mut memory, 0, TWO, CpuOperation::HostWriteAll(&bytes)), TerminalOutcome::Completed(u32::try_from(bytes.len()).expect("len")));
            deny_native_call(libc::SYS_msync, libc::EIO);
            let outcome = complete(&mut memory, 0, ONE, CpuOperation::Flush);
            assert!(matches!(outcome, TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain } if error.os_code() == libc::EIO));
            assert_eq!(memory.table[0], Granule::Poisoned);
            assert_eq!(memory.table[1], Granule::Stable(Stable::HostDirty));
            assert_eq!(memory.submit(0, TWO, CpuOperation::Flush).expect_err("poisoned").kind(), ErrorKind::InvalidInput);
        }).expect("start test thread").join().expect("flush test thread");
    });
}

#[expect(clippy::expect_used, reason = "constant filter fields fit the Linux ABI")]
fn deny_native_call(syscall: libc::c_long, errno: libc::c_int) {
    let instruction = |code: u32, yes, no, k| libc::sock_filter {
        code: u16::try_from(code).expect("BPF opcode"),
        jt: yes,
        jf: no,
        k,
    };
    let mut filter = [
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            0,
            1,
            u32::try_from(syscall).expect("syscall number"),
        ),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            0,
            libc::SECCOMP_RET_ERRNO | u32::try_from(errno).expect("errno"),
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len()).expect("length"),
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: this changes only the test thread's privileges.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }, 0);
    // SAFETY: the kernel copies the live filter before prctl returns;
    // only this test thread receives the filter.
    let installed =
        unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &raw const program) };
    assert_eq!(installed, 0);
}

#[test]
fn sparse_failed_replacement_preserves_other_granules() {
    std::thread::scope(|scope| {
        std::thread::Builder::new().spawn_scoped(scope, || {
            let Some(mut memory) = fixture(3) else { return };
            // A fixed low address prevents other tests from reusing the
            // released parts of this reservation before we probe them.
            let base = NonNull::new(core::ptr::without_provenance_mut::<u8>((1 << 38) + (1 << 20))).expect("low address");
            memory.reservation = Reservation::at(order(), 3, base).expect("reserve low");
            let range = |index: usize| RawRange {
                ptr: NonNull::new(base.as_ptr().wrapping_add(index * order().bytes())).expect("span address"),
                len: order().bytes(),
                tag: sys::Tag::of(base),
            };
            deny_native_call(libc::SYS_mremap, libc::EIO);
            let outcome = complete(&mut memory, 1, ONE, CpuOperation::Bind);
            assert!(matches!(outcome, TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain } if error.os_code() == libc::EIO));
            assert_eq!(&*memory.table, &[Granule::Stable(Stable::Unbound), Granule::Poisoned, Granule::Stable(Stable::Unbound)]);
            assert_eq!(memory.reservation.core.state(1), Some(crate::vm::Granule::Poisoned));
            assert_eq!(memory.submit(1, ONE, CpuOperation::Bind).expect_err("poisoned").kind(), ErrorKind::InvalidInput);
            drop(memory);
            // SAFETY: the injected restriction stopped mremap before replacement;
            // this low span remains ours if teardown correctly retained it.
            assert_eq!(unsafe { sys::os::reserve_again(range(1)) }, sys::os::Left::Unknown);
            for index in [0, 2] {
                // SAFETY: these low spans are exclusively used by this test;
                // reserve_again replaces nothing.
                assert_eq!(unsafe { sys::os::reserve_again(range(index)) }, sys::os::Left::Reserved);
            }
            for index in 0..3 {
                // SAFETY: all three low spans are now owned by this test and
                // have no references or native operations outstanding.
                unsafe { sys::os::unmap(range(index).ptr, range(index).len) }.expect("release test granule");
            }
        }).expect("start test thread").join().expect("replacement test thread");
    });
}

#[test]
fn sparse_partial_native_read_reports_count_and_poison() {
    use CpuOperation::*;
    let Some(mut memory) = fixture(2) else { return };
    let input = vec![3; 2 * order().bytes()];
    let mut output = vec![0; order().bytes()];
    assert_eq!(complete(&mut memory, 0, TWO, Bind), TerminalOutcome::Completed(0));
    assert_eq!(
        complete(&mut memory, 0, TWO, HostWriteAll(&input)),
        TerminalOutcome::Completed(u32::try_from(input.len()).expect("len"))
    );
    assert_eq!(complete(&mut memory, 0, TWO, Flush), TerminalOutcome::Completed(0));
    // Substitute a one-byte device target to force an actual short read.
    // The host mappings still own the original memfd until teardown.
    let short = rustix::fs::memfd_create("short-sparse-test", MemfdFlags::CLOEXEC).expect("file");
    assert_eq!(rustix::io::pwrite(&short, &[0x95], 0).expect("write"), 1);
    memory.file = short;
    assert!(
        matches!(complete(&mut memory, 0, ONE, DeviceRead(&mut output)), TerminalOutcome::Failed { effect: FailureEffect::Partial(count), .. } if count == ONE)
    );
    assert_eq!(output[0], 0x95);
    assert!(output[1..].iter().all(|&byte| byte == 0));
    assert_eq!(memory.table[0], Granule::Poisoned);
    assert_eq!(memory.table[1], Granule::Stable(Stable::Visible));
}
