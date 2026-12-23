//! Starts [`ChildCommand`](crate::process::ChildCommand)s on a pool worker.
//!
//! Every route gives the child exactly its three standard descriptors:
//!
//! * Linux: `clone(2)` with `CLONE_VM | CLONE_VFORK | CLONE_PIDFD`, as the C
//!   libraries' `posix_spawn` does. The kernel makes the pidfd with the
//!   child, so no PID is ever looked up, and no page is copied or
//!   write-protected however much memory the engines hold. glibc's
//!   `pidfd_spawnp` needs 2.39 and musl has none; `posix_spawn` with
//!   `pidfd_open` could name another process if `SIGCHLD` is ignored.
//!   A command with a control group uses `clone3(2)` without sharing memory:
//!   it takes the group with the child, and a child that shares memory needs
//!   a stack switch only assembly can make.
//! * FreeBSD: `pdfork(2)`, whose process descriptor is made the same way.
//! * Other BSDs, illumos and Solaris: `fork(2)`. Their `posix_spawn` cannot
//!   close every other descriptor or change the directory everywhere.
//! * Apple: `posix_spawn(2)` with `POSIX_SPAWN_CLOEXEC_DEFAULT`.
//!
//! A forked child makes only async-signal-safe calls. It reports a failure
//! through a close-on-exec pipe, so end of file means the program runs.

use alloc::vec::Vec;
use core::ffi::{c_char, c_int};
use core::ptr;
use std::os::fd::{AsFd as _, OwnedFd};

use crate::error::Error;
use crate::process_ops::ChildHandle;
use crate::spawn::Parts;

/// The lowest descriptor above the standard ones.
const ABOVE_STDIO: c_int = 3;

/// Starts `parts`.
///
/// # Errors
///
/// The system's error for a descriptor, the fork, the working directory or
/// the program. No child is left.
pub(crate) fn spawn(parts: &Parts) -> Result<ChildHandle, Error> {
    let words = pointers(Some(parts.program.as_c_str().as_ptr()), &parts.args)?;
    let environment = pointers(None, &parts.env)?;
    let [input, output, errors] = &parts.stdio;
    let stdio = [standard(input.as_ref())?, standard(output.as_ref())?, standard(errors.as_ref())?];
    start(&Image {
        program: parts.program.as_c_str().as_ptr(),
        argv: words.as_ptr(),
        envp: environment.as_ptr(),
        directory: parts.current_dir.as_ref().map_or(ptr::null(), |dir| dir.as_c_str().as_ptr()),
        stdio: stdio.each_ref().map(std::os::fd::AsRawFd::as_raw_fd),
        #[cfg(target_os = "linux")]
        group: parts.group.as_ref().map(std::os::fd::AsRawFd::as_raw_fd),
    })
}

/// What the child turns into: pointers and descriptors `spawn` keeps valid.
struct Image {
    program: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    /// Null to stay in this process's directory.
    directory: *const c_char,
    /// All above the standard descriptors, so `dup2` onto those never
    /// overwrites one still needed and always clears close-on-exec.
    stdio: [c_int; 3],
    /// The control group to start in.
    #[cfg(target_os = "linux")]
    group: Option<c_int>,
}

/// `first` and the address of each NUL-terminated string in `block`, ending
/// in a null pointer.
fn pointers(first: Option<*const c_char>, block: &[u8]) -> Result<Vec<*const c_char>, Error> {
    let strings = block.split_inclusive(|&byte| byte == 0).count();
    let mut out = crate::fallible::vec(strings.saturating_add(2))?;
    out.extend(first);
    out.extend(block.split_inclusive(|&byte| byte == 0).map(|string| string.as_ptr().cast()));
    out.push(ptr::null());
    Ok(out)
}

/// A duplicate of `descriptor`, or the null device, above the standard
/// descriptors and close-on-exec.
fn standard(descriptor: Option<&OwnedFd>) -> Result<OwnedFd, Error> {
    let null;
    let source = if let Some(descriptor) = descriptor {
        descriptor.as_fd()
    } else {
        let flags = rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC;
        null = rustix::fs::open(c"/dev/null", flags, rustix::fs::Mode::empty())?;
        null.as_fd()
    };
    Ok(rustix::io::fcntl_dupfd_cloexec(source, ABOVE_STDIO)?)
}

/// An empty or full signal set.
fn signal_set(full: bool) -> libc::sigset_t {
    let mut set = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
    let filled = if full {
        // SAFETY: `set` is writable storage for one set.
        unsafe { libc::sigfillset(set.as_mut_ptr()) }
    } else {
        // SAFETY: as above.
        unsafe { libc::sigemptyset(set.as_mut_ptr()) }
    };
    debug_assert_eq!(filled, 0, "both fail only for a bad address");
    // SAFETY: the call above initialised the whole set.
    unsafe { set.assume_init() }
}

#[cfg(target_vendor = "apple")]
fn start(image: &Image) -> Result<ChildHandle, Error> {
    /// Destroys what `posix_spawn_file_actions_init` made.
    struct Actions(libc::posix_spawn_file_actions_t);
    impl Drop for Actions {
        fn drop(&mut self) {
            // SAFETY: initialised in `start` and destroyed only here.
            unsafe { libc::posix_spawn_file_actions_destroy(&raw mut self.0) };
        }
    }
    /// Destroys what `posix_spawnattr_init` made.
    struct Attributes(libc::posix_spawnattr_t);
    impl Drop for Attributes {
        fn drop(&mut self) {
            // SAFETY: initialised in `start` and destroyed only here.
            unsafe { libc::posix_spawnattr_destroy(&raw mut self.0) };
        }
    }
    let check = |code: c_int| {
        if code == 0 { Ok(()) } else { Err(Error::from(std::io::Error::from_raw_os_error(code))) }
    };

    let mut actions: libc::posix_spawn_file_actions_t = ptr::null_mut();
    // SAFETY: `actions` is writable storage for the object.
    check(unsafe { libc::posix_spawn_file_actions_init(&raw mut actions) })?;
    let mut actions = Actions(actions);
    for (&from, to) in image.stdio.iter().zip(0..) {
        // SAFETY: `actions` is initialised.
        check(unsafe { libc::posix_spawn_file_actions_adddup2(&raw mut actions.0, from, to) })?;
    }
    // `libc` declares the action on macOS alone.
    #[cfg(not(target_os = "macos"))]
    if !image.directory.is_null() {
        return Err(Error::new(crate::error::ErrorKind::Unsupported));
    }
    #[cfg(target_os = "macos")]
    if !image.directory.is_null() {
        // SAFETY: `actions` is initialised, and the path is a live C string.
        check(unsafe {
            libc::posix_spawn_file_actions_addchdir_np(&raw mut actions.0, image.directory)
        })?;
    }

    let mut attributes: libc::posix_spawnattr_t = ptr::null_mut();
    // SAFETY: `attributes` is writable storage for the object.
    check(unsafe { libc::posix_spawnattr_init(&raw mut attributes) })?;
    let mut attributes = Attributes(attributes);
    let (none, all) = (signal_set(false), signal_set(true));
    // SAFETY: `attributes` is initialised and `none` is a live set.
    check(unsafe { libc::posix_spawnattr_setsigmask(&raw mut attributes.0, &raw const none) })?;
    // SAFETY: as above, for `all`.
    check(unsafe { libc::posix_spawnattr_setsigdefault(&raw mut attributes.0, &raw const all) })?;
    let flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT
        | libc::POSIX_SPAWN_SETSIGMASK
        | libc::POSIX_SPAWN_SETSIGDEF;
    let flags = libc::c_short::try_from(flags)
        .map_err(|_| Error::new(crate::error::ErrorKind::InvalidInput))?;
    // SAFETY: `attributes` is initialised.
    check(unsafe { libc::posix_spawnattr_setflags(&raw mut attributes.0, flags) })?;

    let mut pid: libc::pid_t = 0;
    // SAFETY: every pointer is live for the call, and both arrays end in
    // null. The call only reads through them despite their C types.
    check(unsafe {
        libc::posix_spawn(
            &raw mut pid,
            image.program,
            &raw const actions.0,
            &raw const attributes.0,
            image.argv.cast(),
            image.envp.cast(),
        )
    })?;
    Ok(ChildHandle::spawned(pid.cast_unsigned()))
}

#[cfg(not(target_vendor = "apple"))]
fn start(image: &Image) -> Result<ChildHandle, Error> {
    use std::os::fd::AsRawFd as _;

    use rustix::io::Errno;

    let (report, sender) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let sender = rustix::io::fcntl_dupfd_cloexec(sender, ABOVE_STDIO)?;
    let birth = Birth { image, sender: sender.as_raw_fd() };
    let blocked = BlockedSignals::block()?;
    let child = fork(&birth);
    drop(blocked);
    let child = child?;
    drop(sender);

    let mut code = [0_u8; size_of::<c_int>()];
    let failure = loop {
        match rustix::io::read(&report, &mut code) {
            Ok(0) => return Ok(child),
            Ok(_) => break Errno::from_raw_os_error(c_int::from_ne_bytes(code)),
            Err(Errno::INTR) => {}
            Err(errno) => break errno,
        }
    };
    child.end();
    Err(failure.into())
}

/// Every signal blocked on this thread until dropped. A handler must not
/// run in the child: it may share this process's memory or its pipes.
#[cfg(not(target_vendor = "apple"))]
struct BlockedSignals(libc::sigset_t);

#[cfg(not(target_vendor = "apple"))]
impl BlockedSignals {
    fn block() -> Result<Self, Error> {
        let (all, mut before) = (signal_set(true), signal_set(false));
        // SAFETY: both sets are live.
        let code =
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &raw const all, &raw mut before) };
        if code != 0 {
            return Err(std::io::Error::from_raw_os_error(code).into());
        }
        Ok(Self(before))
    }
}

#[cfg(not(target_vendor = "apple"))]
impl Drop for BlockedSignals {
    fn drop(&mut self) {
        // SAFETY: the set is live; the old mask is not asked for.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &raw const self.0, ptr::null_mut()) };
    }
}

/// What the child reads before it runs the program.
#[cfg(not(target_vendor = "apple"))]
struct Birth<'a> {
    image: &'a Image,
    /// Where the child reports a failure; above the standard descriptors.
    sender: c_int,
}

/// Runs [`born`] in a new process.
#[cfg(target_os = "linux")]
fn fork(birth: &Birth<'_>) -> Result<ChildHandle, Error> {
    use std::os::fd::FromRawFd as _;

    /// [`born`] as `clone` takes it.
    extern "C" fn enter(birth: *mut core::ffi::c_void) -> c_int {
        // SAFETY: only `clone` below calls this, as `born` requires.
        unsafe { born(birth) }
    }
    /// 64 KiB, which `born` uses little of; `u128` for the stack alignment.
    const STACK: usize = 4096;

    if let Some(group) = birth.image.group {
        return fork_into(birth, group);
    }
    let mut stack = crate::fallible::vec::<u128>(STACK)?;
    // SAFETY: one past the end of the allocation.
    let top = unsafe { stack.as_mut_ptr().add(STACK) };
    let mut pidfd: c_int = -1;
    // SAFETY: the child runs `born` on its own stack while `CLONE_VFORK`
    // suspends this thread until it has left this process's memory, so
    // `birth`, `stack` and `pidfd` outlive its use of them. Every signal is
    // blocked (`start`).
    let pid = unsafe {
        libc::clone(
            enter,
            top.cast(),
            libc::CLONE_VM | libc::CLONE_VFORK | libc::CLONE_PIDFD | libc::SIGCHLD,
            ptr::from_ref(birth).cast_mut().cast(),
            &raw mut pidfd,
        )
    };
    if pid < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if pidfd < 0 {
        // Linux before 5.2 ignores the flag. It has no `close_range` either,
        // so the child has already failed.
        // SAFETY: waits for our own child and stores no status.
        unsafe { libc::waitpid(pid, ptr::null_mut(), 0) };
        return Err(Error::new(crate::error::ErrorKind::Unsupported));
    }
    // SAFETY: the kernel opened `pidfd` for this call, close-on-exec.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    Ok(ChildHandle::spawned(pid.cast_unsigned(), pidfd))
}

/// Runs [`born`] in a new process that starts in the control group `group`.
#[cfg(target_os = "linux")]
fn fork_into(birth: &Birth<'_>, group: c_int) -> Result<ChildHandle, Error> {
    use std::os::fd::FromRawFd as _;

    /// `CLONE_INTO_CGROUP` (`linux/sched.h`); `libc` types the flags `c_int`.
    const INTO_CGROUP: u64 = 0x2_0000_0000;

    let mut pidfd: c_int = -1;
    // SAFETY: all zero bytes are a valid `clone_args`.
    let mut args: libc::clone_args = unsafe { core::mem::zeroed() };
    args.flags = INTO_CGROUP | u64::from(libc::CLONE_PIDFD.cast_unsigned());
    args.pidfd = crate::num::u64_from_usize((&raw mut pidfd).expose_provenance());
    args.exit_signal = u64::from(libc::SIGCHLD.cast_unsigned());
    args.cgroup = u64::from(group.cast_unsigned());
    // SAFETY: `args` is live with its own size, and `pidfd` is writable. The
    // child gets a copy of this process's memory, calls only `born` and
    // `_exit`, and has every signal blocked (`start`).
    let pid = unsafe { libc::syscall(libc::SYS_clone3, &raw const args, size_of_val(&args)) };
    if pid == 0 {
        // SAFETY: this is the new child, and its copy of `birth` is live.
        let code = unsafe { born(ptr::from_ref(birth).cast_mut().cast()) };
        // SAFETY: ends the child without running this process's exit code.
        unsafe { libc::_exit(code) };
    }
    let Ok(pid) = u32::try_from(pid) else {
        return Err(std::io::Error::last_os_error().into());
    };
    // SAFETY: `clone3` succeeded, so it opened `pidfd` for us, close-on-exec.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    Ok(ChildHandle::spawned(pid, pidfd))
}

/// Runs [`born`] in a new process.
#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn fork(birth: &Birth<'_>) -> Result<ChildHandle, Error> {
    #[cfg(target_os = "freebsd")]
    let mut descriptor: c_int = -1;
    // `PD_DAEMON`: closing the descriptor leaves the child running, as
    // dropping a handle does everywhere.
    #[cfg(target_os = "freebsd")]
    // SAFETY: the child calls only `born` and `_exit`; `descriptor` is
    // writable storage.
    let pid = unsafe { libc::pdfork(&raw mut descriptor, libc::PD_CLOEXEC | libc::PD_DAEMON) };
    #[cfg(not(target_os = "freebsd"))]
    // SAFETY: the child calls only `born` and `_exit`.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: this is the forked child with every signal blocked, and
        // its copy of `birth` is live.
        let code = unsafe { born(ptr::from_ref(birth).cast_mut().cast()) };
        // SAFETY: ends the child without running this process's exit code.
        unsafe { libc::_exit(code) };
    }
    if pid < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    #[cfg(target_os = "freebsd")]
    {
        use std::os::fd::FromRawFd as _;
        // SAFETY: `pdfork` succeeded, so it opened `descriptor` for us.
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        Ok(ChildHandle::spawned(pid.cast_unsigned(), descriptor))
    }
    #[cfg(not(target_os = "freebsd"))]
    Ok(ChildHandle::spawned(pid.cast_unsigned()))
}

/// The child: runs the program, or reports why it cannot and returns an
/// exit code. Allocates nothing, takes no lock and cannot panic.
///
/// # Safety
///
/// Runs in a new process with every signal blocked and its own descriptor
/// table. `birth` is a live [`Birth`].
#[cfg(not(target_vendor = "apple"))]
unsafe fn born(birth: *mut core::ffi::c_void) -> c_int {
    // SAFETY: the caller's contract.
    let birth = unsafe { &*birth.cast_const().cast::<Birth<'_>>() };
    // SAFETY: forwarded from the caller.
    let sender = unsafe { exec(birth) };
    let code = last_errno().to_ne_bytes();
    // SAFETY: `code` is live. A failed write leaves nothing else to do.
    unsafe { libc::write(sender, code.as_ptr().cast(), code.len()) };
    127
}

/// Replaces the process with the program. Returns only on failure, with
/// `errno` set and the descriptor to report it on.
///
/// # Safety
///
/// As for [`born`].
#[cfg(not(target_vendor = "apple"))]
unsafe fn exec(birth: &Birth<'_>) -> c_int {
    /// Where the report moves, so one call closes everything above it.
    const REPORT: c_int = ABOVE_STDIO;
    /// Numbers no system uses only fail.
    const LAST_SIGNAL: c_int = if cfg!(target_os = "linux") { 64 } else { 128 };

    let &Birth { image, sender } = birth;
    // SAFETY: all zero bytes are `SIG_DFL` with no flags and an empty mask.
    let default: libc::sigaction = unsafe { core::mem::zeroed() };
    for signal in 1..=LAST_SIGNAL {
        // SAFETY: `default` is live; `SIGKILL` and `SIGSTOP` only fail.
        unsafe { default_action(signal, &default) };
    }
    for (&from, to) in image.stdio.iter().zip(0..) {
        // SAFETY: replaces a standard descriptor of the child alone.
        if unsafe { libc::dup2(from, to) } < 0 {
            return sender;
        }
    }
    // SAFETY: `REPORT` holds either `sender` or a descriptor used up above.
    if unsafe { libc::dup2(sender, REPORT) } < 0 {
        return sender;
    }
    // SAFETY: sets a flag of the child's own descriptor.
    if unsafe { libc::fcntl(REPORT, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return REPORT;
    }
    // SAFETY: closes the child's descriptors; none is used again.
    if !unsafe { close_from(REPORT + 1) } {
        return REPORT;
    }
    // SAFETY: `directory` is null or a live C string.
    if !image.directory.is_null() && unsafe { libc::chdir(image.directory) } < 0 {
        return REPORT;
    }
    let mut none = core::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `none` is writable storage for one set.
    unsafe { libc::sigemptyset(none.as_mut_ptr()) };
    // SAFETY: `sigemptyset` initialised `none`; the old mask is not asked for.
    if unsafe { libc::sigprocmask(libc::SIG_SETMASK, none.as_ptr(), ptr::null_mut()) } < 0 {
        return REPORT;
    }
    // SAFETY: a live path and two live arrays that end in null.
    unsafe { libc::execve(image.program, image.argv, image.envp) };
    REPORT
}

/// Gives `signal` its default action in the child.
///
/// # Safety
///
/// Runs in the child; `default` is `SIG_DFL`.
#[cfg(not(target_vendor = "apple"))]
unsafe fn default_action(signal: c_int, default: &libc::sigaction) {
    // SAFETY: `default` is live; the old action is not asked for.
    unsafe { libc::sigaction(signal, default, ptr::null_mut()) };
}

/// Closes the child's descriptors from `lowest` up; `false` sets `errno`.
///
/// # Safety
///
/// Runs in the child, which uses none of them again.
#[cfg(not(target_vendor = "apple"))]
unsafe fn close_from(lowest: c_int) -> bool {
    core::cfg_select! {
        // By number: glibc wraps it only since 2.34.
        target_os = "linux" => {
            // SAFETY: the caller's contract; the call takes no pointer.
            unsafe { libc::syscall(libc::SYS_close_range, lowest, u32::MAX, 0_u32) == 0 }
        }
        target_os = "freebsd" => {
            // SAFETY: the caller's contract.
            unsafe { libc::closefrom(lowest) };
            true
        }
        event_ports => {
            unsafe extern "C" {
                /// `closefrom(3C)`, which `libc` does not declare here.
                fn closefrom(lowest: c_int);
            }
            // SAFETY: the caller's contract.
            unsafe { closefrom(lowest) };
            true
        }
        _ => {
            // SAFETY: the caller's contract. `EBADF`: none was open.
            unsafe { libc::closefrom(lowest) == 0 || last_errno() == libc::EBADF }
        }
    }
}

/// `errno`, read without allocating.
#[cfg(not(target_vendor = "apple"))]
fn last_errno() -> c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}
