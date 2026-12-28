use alloc::ffi::CString;
use std::fs::File;
use std::os::fd::AsFd;

use charon::backend::BackendMask;
use charon::buf::{Heap, IoBuf};
use charon::engine::{Config, Engine};
use charon::error::ErrorKind;
use charon::op::{
    Disposition, Done, FailureEffect, FileAccess, SocketDomain, SocketType, SyscallOp,
    TerminalOutcome,
};
use charon::options::SocketSetup;
use charon::path::KernelPath;
use charon::process::ProcessControlBlock;
use charon::state::Completed;

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
type Resource = libc::__rlimit_resource_t;
#[cfg(any(kqueue, target_env = "musl"))]
type Resource = libc::c_int;
pub(super) static PCB: ProcessControlBlock = ProcessControlBlock::new();

#[cfg(kqueue)]
pub(super) fn run_kqueue() {
    use std::os::unix::process::ExitStatusExt as _;
    let primary = if cfg!(target_vendor = "apple") {
        BackendMask::DARWIN_KQUEUE
    } else {
        BackendMask::BSD_KQUEUE
    };
    let primaries =
        [("kqueue", primary | BackendMask::BLOCKING_POOL), ("pool", BackendMask::BLOCKING_POOL)];
    if let Ok(arg) = std::env::var("CHARON_TEST_FSIZE_PRIMARY") {
        let (name, backends) =
            primaries.into_iter().find(|(name, _)| *name == arg).expect("child primary");
        file_size(name, backends);
        return;
    }
    #[cfg(target_os = "freebsd")]
    if let Ok(arg) = std::env::var("CHARON_TEST_COPY_PRIMARY") {
        let (name, backends) =
            primaries.into_iter().find(|(name, _)| *name == arg).expect("child primary");
        copy_at_limit(name, backends);
        return;
    }
    #[cfg(target_os = "freebsd")]
    if let Ok(arg) = std::env::var("CHARON_TEST_RESERVE_PRIMARY") {
        let (name, backends) =
            primaries.into_iter().find(|(name, _)| *name == arg).expect("child primary");
        reserve_at_limit(name, backends);
        return;
    }
    #[cfg(target_os = "freebsd")]
    let ufs = temp_is_ufs();
    let child = |variable, name| {
        std::process::Command::new(std::env::current_exe().expect("test executable"))
            .env(variable, name)
            .status()
            .expect("file-size child")
    };
    for (name, _) in primaries {
        assert_eq!(
            child("CHARON_TEST_FSIZE_PRIMARY", name).signal(),
            Some(libc::SIGXFSZ),
            "{name}: default disposition"
        );
        #[cfg(target_os = "freebsd")]
        assert_eq!(
            child("CHARON_TEST_COPY_PRIMARY", name).signal(),
            Some(libc::SIGXFSZ),
            "{name}: file-range copy with default disposition"
        );
        #[cfg(target_os = "freebsd")]
        if ufs {
            assert_eq!(
                child("CHARON_TEST_RESERVE_PRIMARY", name).signal(),
                Some(libc::SIGXFSZ),
                "{name}: opted-in reservation with default signal disposition"
            );
        }
    }
    #[cfg(target_os = "freebsd")]
    rights_at_descriptor_limit("kqueue", primaries[0].1);
    PCB.ignore_file_size_signal().expect("ignore SIGXFSZ");
    for (name, backends) in primaries {
        assert!(
            child("CHARON_TEST_FSIZE_PRIMARY", name).success(),
            "{name}: inherited ignored disposition"
        );
        #[cfg(target_os = "freebsd")]
        assert!(
            child("CHARON_TEST_COPY_PRIMARY", name).success(),
            "{name}: file-range copy with inherited ignored disposition"
        );
        #[cfg(target_os = "freebsd")]
        if ufs {
            assert!(
                child("CHARON_TEST_RESERVE_PRIMARY", name).success(),
                "{name}: opted-in reservation with inherited ignored disposition"
            );
        }
        println!(
            "limits: writes at the file-size limit with both signal dispositions on {name} ... ok"
        );
        // DragonFly 6.4.2 does not apply a lowered `RLIMIT_NOFILE` to `dup`
        // or `open` in the running process (native probe), so these tests
        // cannot reach the limit there.
        if cfg!(target_os = "dragonfly") {
            println!("limits: descriptor exhaustion on {name} ... skipped (no lowered limit)");
            continue;
        }
        descriptors(name, backends);
        failed_setups(name, backends);
        println!("limits: descriptor exhaustion and socket setup cleanup on {name} ... ok");
    }
    wired_view_at_limit("pool", BackendMask::BLOCKING_POOL);
}

/// A vouched view wires its pages: at the locked-memory limit
/// (`RLIMIT_MEMLOCK`) the map fails with `LimitReached` and `NoEffect`,
/// its granule reserved again and mappable once the limit allows.
#[cfg(kqueue)]
fn wired_view_at_limit(name: &str, backends: BackendMask) {
    use std::os::unix::fs::FileExt as _;

    use charon::quirks::Quirks;
    use charon::slab::GranuleOrder;
    use charon::vm::{Reservation, VmRange, VmSlice, Vouch};

    let order = GranuleOrder::new(16).expect("order");
    let reservation = Reservation::new(order, 1).expect("reserve");
    let path = std::env::temp_dir().join(format!("charon-wired-{}", std::process::id()));
    let file =
        File::options().read(true).write(true).create_new(true).open(&path).expect("scratch file");
    std::fs::remove_file(&path).expect("unlink scratch file");
    file.set_len(1 << 16).expect("length");
    file.write_all_at(b"wired", 0).expect("seed");
    let cfg = config(backends).with_quirks(Quirks::MAP_MAY_LOSE_GRANULES);
    Engine::<VmSlice<'_>>::scope(&PCB, &cfg, |engine| {
        let region = engine.register_reservation(&reservation).expect("register");
        let range = VmRange { region, first: 0, count: core::num::NonZeroU32::MIN };
        let map = || SyscallOp::MemMap {
            target: file.as_fd().into(),
            offset: 0,
            range,
            // SAFETY: nothing else maps or truncates the file while the
            // view lives.
            vouch: Some(unsafe { Vouch::new() }),
        };
        let old = set_limit(libc::RLIMIT_MEMLOCK, 0);
        let _ticket = engine.submit(map()).expect("submit map at the limit");
        let outcome = engine.wait().expect("wait").expect("in flight").outcome;
        set_limit(libc::RLIMIT_MEMLOCK, old);
        assert!(limited(outcome), "{name}: wired view at the limit: {outcome:?}");
        assert!(reservation.take(0).is_none(), "{name}: granule reserved again");
        let _ticket = engine.submit(map()).expect("submit map once allowed");
        let outcome = engine.wait().expect("wait").expect("in flight").outcome;
        assert_eq!(outcome, TerminalOutcome::Completed(0), "{name}: wired view");
        let mut view = IoBuf::new(reservation.take(0).expect("mapped"));
        view.set_len(5);
        assert_eq!(view.as_slice(), b"wired", "{name}: view bytes");
    })
    .expect("engine");
    println!("limits: wired view at the locked-memory limit on {name} ... ok");
}

#[cfg(kqueue)]
fn file_size(name: &str, backends: BackendMask) {
    let path = std::env::temp_dir().join(format!("charon-fsize-{}", std::process::id()));
    let target = File::create_new(&path).expect("scratch file");
    std::fs::remove_file(&path).expect("unlink scratch file");
    Engine::scope(&PCB, &config(backends), |engine| {
        assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
        let old = set_limit(libc::RLIMIT_FSIZE, 4);
        let buf = write_at_limit(engine, &target, name);
        set_limit(libc::RLIMIT_FSIZE, old);
        write_after_limit(engine, &target, name, buf);
    })
    .expect("engine");
}

/// A file-range copy crossing `RLIMIT_FSIZE` completes short at the
/// limit; one starting at the limit fails with `LimitReached` and
/// `NoEffect`. With `SIGXFSZ` at its default, the crossing copy ends
/// the process, as a write does.
#[cfg(target_os = "freebsd")]
fn copy_at_limit(name: &str, backends: BackendMask) {
    use std::io::Write as _;
    let scratch = |tag: &str| {
        let path = std::env::temp_dir().join(format!("charon-{tag}-{}", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("scratch file");
        std::fs::remove_file(&path).expect("unlink scratch file");
        file
    };
    let (mut source, target) = (scratch("copy-from"), scratch("copy-to"));
    source.write_all(b"abcdefgh").expect("seed source");
    Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
        assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
        let copy = |to_offset| SyscallOp::CopyFileRange {
            from: source.as_fd().into(),
            from_offset: Some(0),
            to: target.as_fd().into(),
            to_offset: Some(to_offset),
            len: 8,
        };
        let old = set_limit(libc::RLIMIT_FSIZE, 4);
        let _ticket = engine.submit(copy(0)).expect("submit crossing copy");
        let crossing = engine.wait().expect("wait").expect("in flight").outcome;
        let _ticket = engine.submit(copy(4)).expect("submit copy at the limit");
        let at_limit = engine.wait().expect("wait").expect("in flight").outcome;
        set_limit(libc::RLIMIT_FSIZE, old);
        // UFS copies up to the limit; ZFS refuses the whole crossing copy.
        let expected_len = if temp_is_ufs() {
            assert_eq!(crossing, TerminalOutcome::Completed(4), "{name} crossing copy");
            4
        } else {
            assert!(limited(crossing), "{name} crossing copy: {crossing:?}");
            0
        };
        assert!(limited(at_limit), "{name} copy at limit: {at_limit:?}");
        assert_eq!(target.metadata().expect("meta").len(), expected_len, "{name} copied length");
    })
    .expect("engine");
}

#[cfg(target_os = "freebsd")]
fn temp_is_ufs() -> bool {
    let dir = File::open(std::env::temp_dir()).expect("temp directory");
    let fs = rustix::fs::fstatfs(&dir).expect("temp filesystem");
    fs.f_fstypename.map(core::ffi::c_char::to_ne_bytes).as_flattened().starts_with(b"ufs\0")
}

#[cfg(target_os = "freebsd")]
fn reserve_at_limit(name: &str, backends: BackendMask) {
    use charon::op::Allocation;
    use charon::quirks::Quirks;
    use core::num::NonZeroU64;
    use std::os::unix::fs::MetadataExt as _;

    const LIMIT: u64 = 256 * 1024;
    const RANGE: u64 = 2 * LIMIT;
    const SPARSE_SIZE: u64 = 2 * RANGE;
    let path = std::env::temp_dir().join(format!("charon-reserve-{}", std::process::id()));
    let target = File::create_new(&path).expect("scratch file");
    std::fs::remove_file(&path).expect("unlink scratch file");
    let cfg = config(backends).with_quirks(Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
        let mut reserve = || {
            let _ticket = engine
                .submit(SyscallOp::Fallocate {
                    target: target.as_fd().into(),
                    offset: 0,
                    len: NonZeroU64::new(RANGE).expect("nonempty"),
                    mode: Allocation::Reserve,
                })
                .expect("submit reserve");
            let done = engine.wait().expect("wait").expect("in flight");
            core::assert_matches!(done.done, Done::Fallocate);
            core::assert_matches!(
                done.outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                    if error.kind() == ErrorKind::LimitReached
                        && error.os_code() == libc::EFBIG
            );
        };

        target.set_len(SPARSE_SIZE).expect("sparse file");
        let before = target.metadata().expect("sparse metadata");
        let old = set_limit(libc::RLIMIT_FSIZE, libc::rlim_t::try_from(LIMIT).expect("limit fits"));
        reserve();
        let after = target.metadata().expect("partly allocated metadata");
        assert_eq!(after.len(), SPARSE_SIZE);
        assert!(after.blocks() > before.blocks(), "{name}: blocks allocated before EFBIG");

        target.set_len(0).expect("empty file");
        let before = target.metadata().expect("empty metadata");
        reserve();
        let after = target.metadata().expect("refused growth metadata");
        assert_eq!(after.len(), 0);
        assert_eq!(after.blocks(), before.blocks());
        set_limit(libc::RLIMIT_FSIZE, old);
        println!("limits: FreeBSD reservation effects at the file-size limit on {name} ... ok");
    })
    .expect("engine");
}

fn config(backends: BackendMask) -> Config {
    Config::default().with_capacity(4).with_backends(backends)
}
pub(super) fn write_at_limit(
    engine: &mut Engine<'_, Heap>,
    target: &File,
    name: &str,
) -> IoBuf<Heap, Completed> {
    let mut buf = IoBuf::try_heap(8).expect("heap");
    buf.fill_from(b"abcdefgh");
    let _ticket = engine
        .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(0) })
        .expect("submit crossing write");
    let done = engine.wait().expect("wait").expect("in flight");
    let Done::Write(buf) = done.done else { panic!("{name}: write buffer back") };
    let buf = if cfg!(any(target_os = "freebsd", target_os = "netbsd", target_os = "dragonfly"))
        && limited(done.outcome)
    {
        // FreeBSD ZFS may, and NetBSD FFS and DragonFly HAMMER2 do, refuse the entire write
        // that crosses the limit.
        assert_eq!(target.metadata().expect("meta").len(), 0, "{name} crossing write len");
        let mut buf = buf.reset();
        buf.fill_from(b"abcd");
        let _ticket = engine
            .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(0) })
            .expect("submit write up to the limit");
        let done = engine.wait().expect("wait").expect("in flight");
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{name} exact-limit write");
        let Done::Write(buf) = done.done else { panic!("{name}: write buffer back") };
        buf
    } else {
        assert_eq!(done.outcome, TerminalOutcome::Completed(4), "{name} crossing write");
        buf
    };
    assert_eq!(target.metadata().expect("meta").len(), 4, "{name} reached the limit");
    let mut buf = buf.reset();
    buf.fill_from(b"abcdefgh");
    let _ticket = engine
        .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(4) })
        .expect("submit limited write");
    let done = engine.wait().expect("wait").expect("in flight");
    assert!(limited(done.outcome), "{name} write at limit: {:?}", done.outcome);
    assert_eq!(target.metadata().expect("meta").len(), 4, "{name} limited write len");
    let Done::Write(buf) = done.done else { panic!("{name}: write buffer back") };
    buf
}

pub(super) fn write_after_limit(
    engine: &mut Engine<'_, Heap>,
    target: &File,
    name: &str,
    buf: IoBuf<Heap, Completed>,
) {
    let mut buf = buf.reset();
    buf.fill_from(b"abcdefgh");
    let _ticket = engine
        .submit(SyscallOp::Write { target: target.as_fd().into(), buf, offset: Some(4) })
        .expect("submit raised write");
    let done = engine.wait().expect("wait").expect("in flight");
    assert_eq!(done.outcome, TerminalOutcome::Completed(8), "{name} write once allowed");
    assert_eq!(target.metadata().expect("meta").len(), 12, "{name} final size");
}

pub(super) fn limited(outcome: TerminalOutcome) -> bool {
    matches!(
        outcome,
        TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
            if error.kind() == ErrorKind::LimitReached
    )
}

/// Sets the soft `resource` limit to `limit`, returning the old one.
pub(super) fn set_limit(resource: Resource, limit: libc::rlim_t) -> libc::rlim_t {
    let mut old = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `old` is a valid out-structure for the call.
    assert_eq!(unsafe { libc::getrlimit(resource, &raw mut old) }, 0);
    let new = libc::rlimit { rlim_cur: limit, rlim_max: old.rlim_max };
    // SAFETY: `new` is a valid structure for the call.
    assert_eq!(unsafe { libc::setrlimit(resource, &raw const new) }, 0, "setrlimit");
    old.rlim_cur
}

/// The number the next descriptor would get.
fn lowest_free_descriptor() -> libc::rlim_t {
    // SAFETY: duplicates standard input, closed below.
    let fd = unsafe { libc::dup(0) };
    assert!(fd > 3, "descriptors 0 to 3 in use");
    // SAFETY: the duplicate just made, owned by nothing else.
    unsafe { libc::close(fd) };
    libc::rlim_t::from(u32::try_from(fd).expect("non-negative"))
}

/// Two pending rights and one free descriptor exercise receive cleanup
/// without changing the hard limit or unrelated processes.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(super) fn rights_at_descriptor_limit(name: &str, backends: BackendMask) {
    use charon::net::{HandleBuf, HandleReceipt};
    use core::time::Duration;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::{IoSlice, Read as _};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
        let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
        let receiver = engine.register(receiver).expect("register receiver").id();
        let (exported, mut witness) = UnixStream::pair().expect("witness socket");
        let rights = [exported.as_fd(); 2];
        let mut control = [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut control);
        assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
        assert_eq!(
            rustix::net::sendmsg(&sender, &[IoSlice::new(b"r")], &mut control, SendFlags::DONTWAIT)
                .expect("queue two rights"),
            1
        );
        drop(exported);
        let packet = engine
            .queue(SyscallOp::RecvHandles {
                target: receiver.into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("arm the receive before lowering the limit");

        let spare = lowest_free_descriptor().checked_add(1).expect("one reserved entry");
        let old = set_limit(libc::RLIMIT_NOFILE, spare);
        let completion = engine.wait();
        set_limit(libc::RLIMIT_NOFILE, old);
        let completion = completion.expect("wait").expect("terminal receive");
        assert_eq!(completion.cookie, packet.cookie());
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        let receipt = buf.take();
        #[cfg(target_os = "linux")]
        {
            assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
            core::assert_matches!(receipt, Some(HandleReceipt::Truncated { marker: Some(b'r') }));
        }
        #[cfg(target_os = "freebsd")]
        {
            core::assert_matches!(
                completion.outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                    if error.kind() == ErrorKind::LimitReached && error.os_code() == libc::EMFILE
            );
            assert!(receipt.is_none());
        }
        // FreeBSD can defer closing the kernel's queued references.
        witness.set_read_timeout(Some(Duration::from_secs(2))).expect("witness deadline");
        let mut byte = [0_u8];
        assert_eq!(witness.read(&mut byte).expect("all transferred copies closed"), 0);

        assert_eq!(sender.send(b"n").expect("queue next marker"), 1);
        let _ticket = engine
            .submit(SyscallOp::RecvHandles { target: receiver.into(), buf })
            .expect("receive after restoring the limit");
        let completion = engine.wait().expect("wait").expect("second receive");
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b'n', handles })
            if handles.is_empty());
    })
    .expect("engine");
    println!("limits: rights at the descriptor limit on {name} ... ok");
}

/// With the system's file table full (`ENFILE`) and descriptor numbers
/// to spare, ordinary rights reuse the open files. With
/// `SO_PASSPIDFD`, the additional process descriptor needs a new file
/// and failure truncates the whole receipt. Both paths recover.
#[cfg(target_os = "linux")]
pub(super) fn rights_at_system_file_limit(name: &str, backends: BackendMask, pass_pidfd: bool) {
    use charon::net::{HandleBuf, HandleReceipt};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixDatagram;

    fn queue_two(sender: &UnixDatagram) {
        let (first, second) = UnixDatagram::pair().expect("passed sockets");
        let rights = [first.as_fd(), second.as_fd()];
        let mut control = [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut control);
        assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
        let sent =
            rustix::net::sendmsg(sender, &[IoSlice::new(b"s")], &mut control, SendFlags::DONTWAIT);
        assert_eq!(sent.expect("queue two rights"), 1);
    }

    let descriptor_count = || std::fs::read_dir("/proc/self/fd").expect("descriptor list").count();
    let (sender, receiver) = UnixDatagram::pair().expect("datagrams");
    if pass_pidfd {
        let enabled = 1_i32;
        // SAFETY: receiver and the option value stay live for the call.
        let result = unsafe {
            libc::setsockopt(
                receiver.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSPIDFD,
                (&raw const enabled).cast(),
                u32::try_from(size_of::<i32>()).expect("socket option size"),
            )
        };
        if result != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOPROTOOPT)
        {
            println!("limits: SO_PASSPIDFD is unavailable on {name}");
            return;
        }
        assert_eq!(result, 0, "enable SO_PASSPIDFD");
    }
    Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
        let receiver = engine.register(receiver).expect("register receiver").id();
        let before = descriptor_count();
        queue_two(&sender);
        let packet = engine
            .queue(SyscallOp::RecvHandles {
                target: receiver.into(),
                buf: HandleBuf::try_new().expect("allocate"),
            })
            .expect("arm the receive before filling the file table");

        let mut filler = Vec::new();
        let error = loop {
            match File::open("/dev/null") {
                Ok(file) => filler.push(file),
                Err(error) => break error,
            }
        };
        assert_eq!(error.raw_os_error(), Some(libc::ENFILE), "file table full, not RLIMIT_NOFILE");
        let completion = engine.wait();
        drop(filler);
        let completion = completion.expect("wait").expect("terminal receive");
        assert_eq!(completion.cookie, packet.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        if pass_pidfd {
            core::assert_matches!(
                buf.take(),
                Some(HandleReceipt::Truncated { marker: Some(b's') })
            );
        } else {
            core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b's', handles })
                if handles.len() == 2);
        }
        assert_eq!(descriptor_count(), before, "descriptor count after the file limit");

        queue_two(&sender);
        let packet = engine
            .submit(SyscallOp::RecvHandles { target: receiver.into(), buf })
            .expect("receive once the file table has room");
        let completion = engine.wait().expect("wait").expect("terminal receive");
        assert_eq!(completion.cookie, packet.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = completion.done else { panic!("receive buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::Message { marker: b's', handles })
            if handles.len() == 2);
        assert_eq!(descriptor_count(), before, "descriptor count after recovery");
    })
    .expect("engine");
    println!(
        "limits: rights at the system file limit on {name} (SO_PASSPIDFD={pass_pidfd}) ... ok"
    );
}

fn path(text: &str) -> KernelPath {
    KernelPath::from(CString::new(text).expect("no nul"))
}

/// With no descriptor to spare (`RLIMIT_NOFILE` at the lowest free
/// number, above 3, where `std`'s duplicates start: at or below it
/// `fcntl(F_DUPFD)` fails with `EINVAL` instead): an open
/// relative to a directory needs the directory duplicated at `submit`
/// on every primary (io_uring holds it for the entry, the pool for
/// the job), so it comes back rejected, intact; an open by absolute
/// path reaches the kernel. FreeBSD creates the file before failing,
/// which requires the opt-in. The other kernels refuse first.
/// Both work once the limit allows.
pub(super) fn descriptors(name: &str, backends: BackendMask) {
    fn create<'e>(absolute: &str) -> SyscallOp<'e, 'static, Heap> {
        SyscallOp::OpenAt {
            dir: None,
            path: path(absolute),
            access: FileAccess::Write,
            disposition: Disposition::CreateNew,
            setup: charon::options::OpenSetup::cached(),
        }
    }
    let dir = std::env::temp_dir().join(format!("charon-limits-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("directory");
    let held = File::open(&dir).expect("open directory");
    let absolute = dir.join("styx");
    let absolute = absolute.to_str().expect("UTF-8 temporary directory");
    let mut cfg = config(backends);
    if cfg!(target_os = "freebsd") {
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let rejected = engine.submit(create(absolute)).expect_err("creating open needs opt-in");
            assert_eq!(rejected.error.kind(), ErrorKind::Unsupported, "{name}");
            core::assert_matches!(rejected.op, SyscallOp::OpenAt { path: back, .. }
                if back.as_c_str().to_bytes() == absolute.as_bytes(), "{name}");
            assert_eq!(engine.in_flight(), 0, "{name}");
        })
        .expect("engine");
        assert!(!std::fs::exists(absolute).expect("look"), "{name}: no creation on rejection");
        cfg = cfg.with_quirks(charon::quirks::Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT);
    }
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert_eq!(engine.active_backends(), backends, "{name} passed its probe");
        let old = set_limit(libc::RLIMIT_NOFILE, lowest_free_descriptor());
        let relative = |dir| SyscallOp::OpenAt {
            dir: Some(dir),
            path: path("acheron"),
            access: FileAccess::Write,
            disposition: Disposition::CreateNew,
            setup: charon::options::OpenSetup::cached(),
        };
        let rejected = engine.submit(relative(held.as_fd().into()));
        let _ticket = engine.submit(create(absolute)).expect("submit");
        let done = engine.wait().expect("wait").expect("in flight");
        set_limit(libc::RLIMIT_NOFILE, old);

        let rejected = rejected.expect_err("{name}: no duplicate to take");
        assert_eq!(rejected.error.kind(), ErrorKind::LimitReached, "{name}");
        let SyscallOp::OpenAt { path: back, .. } = rejected.op else { panic!("{name}: changed") };
        assert_eq!(back.as_c_str(), c"acheron", "{name}");
        assert_eq!(engine.in_flight(), 0, "{name}");
        core::assert_matches!(done.done, Done::OpenAt { file: None, .. }, "{name}");
        let created = std::fs::exists(absolute).expect("look");
        if cfg!(target_os = "freebsd") {
            core::assert_matches!(done.outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                if error.kind() == ErrorKind::LimitReached, "{name}");
            assert!(created, "{name}: created before EMFILE");
        } else {
            assert!(limited(done.outcome), "{name}: {:?}", done.outcome);
            assert!(!created, "{name}: not created");
        }

        let _ticket = engine.submit(relative(held.as_fd().into())).expect("submit");
        let done = engine.wait().expect("wait").expect("in flight");
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{name}: opens once allowed");
    })
    .expect("engine");
    std::fs::remove_dir_all(&dir).expect("clean up");
}

/// With one descriptor to spare, a setup the socket refuses is
/// rejected again and again: each rejection closed the socket it made,
/// or the next would find no descriptor and complete as a failure.
/// The spare is still there afterwards for a socket without a setup.
pub(super) fn failed_setups(name: &str, backends: BackendMask) {
    fn socket<'e, 'f>(setup: Option<&'f SocketSetup<'f>>) -> SyscallOp<'e, 'f, Heap> {
        SyscallOp::Socket { domain: SocketDomain::Ipv4, kind: SocketType::Stream, setup }
    }
    let mut refused = SocketSetup::new();
    // An IPv6 option on an IPv4 socket.
    refused.common.ipv6_v6only = Some(true);
    // Keeps the lowest free number above 3 (`lowest_free_descriptor`).
    let _held = File::open("/dev/null").expect("descriptor");
    let inline = config(backends.union(BackendMask::INLINE));
    Engine::<Heap>::scope(&PCB, &inline, |engine| {
        let old = set_limit(
            libc::RLIMIT_NOFILE,
            lowest_free_descriptor().checked_add(1).expect("one spare"),
        );
        let rejections: Vec<_> = (0..4)
            .map(|_| engine.submit(socket(Some(&refused))).map(drop).map_err(|r| r.error.kind()))
            .collect();
        let spare = engine.submit(socket(None)).map(drop);
        let done = spare.is_ok().then(|| engine.wait().expect("wait").expect("in flight"));
        set_limit(libc::RLIMIT_NOFILE, old);

        for rejection in rejections {
            let kind = rejection.expect_err(name);
            core::assert_matches!(
                kind,
                ErrorKind::Unsupported | ErrorKind::InvalidInput,
                "{name}: {kind:?}"
            );
        }
        let done = done.expect("the spare descriptor is free");
        assert_eq!(done.outcome, TerminalOutcome::Completed(0), "{name}");
        core::assert_matches!(done.done, Done::Socket(Some(_)), "{name}");
    })
    .expect("engine");
}
