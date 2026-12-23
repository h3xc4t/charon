//! [`ChildCommand`]: what [`SyscallOp::Spawn`](crate::op::SyscallOp::Spawn)
//! starts. The engine owns it until the terminal completion.
#![allow(unsafe_code, reason = "a worker fills the command while the engine moves its owner")]

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr::NonNull;
use std::ffi::OsStr;

use crate::error::{Error, ErrorKind};
use crate::op::OwnedDescriptor;
use crate::path::KernelPath;
use crate::process_ops::ChildHandle;

/// A character of an argument or environment block, as the system takes it.
#[cfg(not(windows))]
pub(crate) type Unit = u8;
/// A character of an argument or environment block, as the system takes it.
#[cfg(windows)]
pub(crate) type Unit = u16;

const NUL: Unit = 0;
#[cfg(not(windows))]
const EQUALS: Unit = b'=';
#[cfg(windows)]
const EQUALS: Unit = 0x3d;

/// What holds a child and its descendants from the start.
#[cfg(target_os = "linux")]
pub(crate) type Group = std::os::fd::OwnedFd;
/// What holds a child and its descendants from the start.
#[cfg(windows)]
pub(crate) type Group = std::os::windows::io::OwnedHandle;

/// The parts of a [`ChildCommand`], as a worker sees them.
pub(crate) struct Parts {
    pub(crate) program: KernelPath,
    /// Unix: the arguments after the program, each ending in NUL. Windows:
    /// each quoted, after a space.
    pub(crate) args: Vec<Unit>,
    /// `NAME=value` entries, each ending in NUL.
    pub(crate) env: Vec<Unit>,
    pub(crate) current_dir: Option<KernelPath>,
    pub(crate) stdio: [Option<OwnedDescriptor>; 3],
    /// The control group (Linux) or job object (Windows) the child starts in.
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) group: Option<Group>,
    /// What a successful spawn left for the engine to collect.
    child: Option<ChildHandle>,
}

/// A program, its arguments, environment, working directory and standard
/// handles, for [`SyscallOp::Spawn`](crate::op::SyscallOp::Spawn).
///
/// The child gets nothing that is not named here:
///
/// * The environment starts empty. [`inherit_env`](Self::inherit_env)
///   copies the caller's.
/// * A standard handle left unset is the null device.
/// * No other descriptor of this process reaches the child, whatever its
///   close-on-exec or inheritance flag says.
/// * On Unix every signal has its default action and none is blocked.
///
/// The program is a path. `PATH` is never searched. With
/// [`current_dir`](Self::current_dir) the path must be absolute, since
/// systems disagree on which directory a relative one starts from.
///
/// [`Done::Spawn`](crate::op::Done::Spawn) returns the command on every
/// outcome. It still holds its standard handles: drop it, or the parent
/// keeps the child's end of each pipe open and never reads its end.
pub struct ChildCommand {
    /// From `Box::into_non_null`; freed once, in `drop`.
    parts: NonNull<Parts>,
}

// SAFETY: `ChildCommand` owns its allocation exclusively, like the `Box` it
// came from, and every part is `Send`.
unsafe impl Send for ChildCommand {}

// SAFETY: every part is `Sync`; only the engine lets a worker write through
// the pointer, while it holds the command where no caller can reach it.
unsafe impl Sync for ChildCommand {}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Parts>();
};

impl ChildCommand {
    /// A command that runs `program` with no arguments but its own name, an
    /// empty environment and null standard handles.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`] if the allocator refuses.
    pub fn try_new(program: KernelPath) -> Result<Self, Error> {
        let parts = crate::fallible::boxed(Parts {
            program,
            args: Vec::new(),
            env: Vec::new(),
            current_dir: None,
            stdio: [None, None, None],
            #[cfg(any(target_os = "linux", windows))]
            group: None,
            child: None,
        })?;
        Ok(Self { parts: Box::into_non_null(parts) })
    }

    const fn parts(&self) -> &Parts {
        // SAFETY: the allocation is live, and no worker holds a command that
        // is reachable through a reference (`RawCommand::run`).
        unsafe { self.parts.as_ref() }
    }

    const fn parts_mut(&mut self) -> &mut Parts {
        // SAFETY: as for `parts`, and `&mut self` excludes other references.
        unsafe { self.parts.as_mut() }
    }

    /// Appends one argument. The program's own name comes first already.
    ///
    /// On Windows the argument is quoted so that `CommandLineToArgvW` and
    /// the C runtime read back exactly these characters. Programs that split
    /// their command line another way, such as `cmd.exe`, may not.
    ///
    /// # Errors
    ///
    /// The command is unchanged on [`ErrorKind::InvalidInput`] for an
    /// interior NUL and [`ErrorKind::OutOfMemory`].
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> Result<(), Error> {
        let arg = units(arg.as_ref())?;
        append_arg(&mut self.parts_mut().args, &arg)
    }

    /// Sets one environment variable, replacing an earlier value. Names are
    /// compared without regard to case on Windows.
    ///
    /// # Errors
    ///
    /// The command is unchanged on [`ErrorKind::InvalidInput`] for an empty
    /// name, an interior NUL or an `=` after the name's first character, and
    /// on [`ErrorKind::OutOfMemory`].
    pub fn env(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Result<(), Error> {
        let (name, value) = (units(name.as_ref())?, units(value.as_ref())?);
        set_env(&mut self.parts_mut().env, &name, &value)
    }

    /// Copies every variable this process has now, as [`env`](Self::env)
    /// would.
    ///
    /// # Errors
    ///
    /// As for [`env`](Self::env); the variables copied before the failure
    /// stay.
    pub fn inherit_env(&mut self) -> Result<(), Error> {
        std::env::vars_os().try_for_each(|(name, value)| self.env(name, value))
    }

    /// Starts the child in `directory` instead of this process's current
    /// directory.
    pub fn current_dir(&mut self, directory: KernelPath) {
        self.parts_mut().current_dir = Some(directory);
    }

    /// Gives the child `descriptor` as its standard input. The child gets a
    /// duplicate; the command keeps the original.
    pub fn stdin(&mut self, descriptor: impl Into<OwnedDescriptor>) {
        self.set_stdio(0, descriptor.into());
    }

    /// As [`stdin`](Self::stdin), for the standard output.
    pub fn stdout(&mut self, descriptor: impl Into<OwnedDescriptor>) {
        self.set_stdio(1, descriptor.into());
    }

    /// As [`stdin`](Self::stdin), for the standard error.
    pub fn stderr(&mut self, descriptor: impl Into<OwnedDescriptor>) {
        self.set_stdio(2, descriptor.into());
    }

    /// Starts the child in the version 2 control group whose directory
    /// `group` is open on, so neither it nor a process it starts ever runs
    /// outside the group. The command keeps the descriptor.
    ///
    /// The spawn then copies this process's page tables, as `fork(2)` does,
    /// and takes longer the more memory the process uses. It fails with the
    /// kernel's error if this process may not move a process into the group
    /// or the group's `pids.max` is reached. It needs Linux 5.9.
    ///
    /// A child in a frozen group cannot run its program until the group
    /// thaws, and the spawn holds its worker until then. The operation is
    /// therefore [`ErrorKind::Unsupported`] without
    /// [`Quirks::POOL_MAY_WAIT`](crate::quirks::Quirks::POOL_MAY_WAIT) and
    /// workers of the engine's own.
    #[cfg(target_os = "linux")]
    pub fn cgroup(&mut self, group: impl Into<std::os::fd::OwnedFd>) {
        self.parts_mut().group = Some(group.into());
    }

    /// Starts the child in `job`, so neither it nor a process it starts runs
    /// outside the job, unless the job allows a breakaway. The command keeps
    /// the handle, which needs the `JOB_OBJECT_ASSIGN_PROCESS` right.
    ///
    /// Under `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, closing the job's last
    /// handle ends the child. The command from
    /// [`Done::Spawn`](crate::op::Done::Spawn) can hold that handle.
    #[cfg(windows)]
    pub fn job(&mut self, job: impl Into<std::os::windows::io::OwnedHandle>) {
        self.parts_mut().group = Some(job.into());
    }

    fn set_stdio(&mut self, index: usize, descriptor: OwnedDescriptor) {
        if let Some(slot) = self.parts_mut().stdio.get_mut(index) {
            *slot = Some(descriptor);
        }
    }

    /// Checks what can be checked before anything starts.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a relative program with a working
    /// directory; on Windows also for a socket as a standard handle, a
    /// batch file, and a program or directory that is not UTF-8 or holds a
    /// quotation mark.
    pub(crate) fn check(&self) -> Result<(), Error> {
        let parts = self.parts();
        #[cfg(not(windows))]
        let absolute = parts.program.as_c_str().to_bytes().starts_with(b"/");
        #[cfg(windows)]
        let absolute = {
            let invalid = |_| Error::new(ErrorKind::InvalidInput);
            let program = parts.program.as_c_str().to_str().map_err(invalid)?;
            if let Some(directory) = &parts.current_dir {
                directory.as_c_str().to_str().map_err(invalid)?;
            }
            let socket =
                parts.stdio.iter().flatten().any(|std| matches!(std, OwnedDescriptor::Socket(_)));
            // `cmd.exe` runs batch files and splits the line by its own
            // rules, so a quoted argument could run another command.
            if socket || program.contains('"') || is_batch(program) {
                return Err(Error::new(ErrorKind::InvalidInput));
            }
            std::path::Path::new(program).is_absolute()
        };
        if parts.current_dir.is_some() && !absolute {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(())
    }

    /// What the worker fills.
    pub(crate) const fn raw(&self) -> RawCommand {
        RawCommand {
            parts: self.parts,
            #[cfg(target_os = "linux")]
            may_wait: self.parts().group.is_some(),
        }
    }

    /// The child a successful spawn started.
    pub(crate) const fn take_child(&mut self) -> Option<ChildHandle> {
        self.parts_mut().child.take()
    }
}

impl Drop for ChildCommand {
    fn drop(&mut self) {
        // SAFETY: `parts` came from `Box::into_non_null` and is reclaimed
        // only here.
        drop(unsafe { Box::from_non_null(self.parts) });
    }
}

impl core::fmt::Debug for ChildCommand {
    /// Leaves out the arguments and the environment, which may hold secrets.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChildCommand").finish_non_exhaustive()
    }
}

/// A command's address, as a worker sees it. The engine keeps the
/// [`ChildCommand`] alive and untouched until the terminal event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawCommand {
    #[cfg_attr(target_os = "redox", expect(dead_code, reason = "no spawn route on this target"))]
    parts: NonNull<Parts>,
    /// The command names a control group, which may be frozen.
    #[cfg(target_os = "linux")]
    pub(crate) may_wait: bool,
}

// SAFETY: one worker uses the parts, which are `Send`, while the engine
// leaves them alone.
unsafe impl Send for RawCommand {}

impl RawCommand {
    /// Starts the child and leaves its handle in the command.
    ///
    /// # Errors
    ///
    /// As `sys::os::spawn::spawn`: no child is left.
    ///
    /// # Safety
    ///
    /// The operation must be in flight, and nothing else may access the
    /// command until its result is reported.
    #[cfg(any(target_os = "linux", kqueue, event_ports, windows))]
    pub(crate) unsafe fn run(mut self) -> Result<u32, Error> {
        // SAFETY: the caller's contract.
        let parts = unsafe { self.parts.as_mut() };
        parts.child = Some(crate::sys::os::spawn::spawn(parts)?);
        Ok(0)
    }
}

/// `text` in the system's characters.
fn units(text: &OsStr) -> Result<Vec<Unit>, Error> {
    let mut out = crate::fallible::vec(text.len())?;
    #[cfg(not(windows))]
    out.extend_from_slice(text.as_encoded_bytes());
    // Never more units than bytes in the encoded form.
    #[cfg(windows)]
    out.extend(std::os::windows::ffi::OsStrExt::encode_wide(text));
    if out.contains(&NUL) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    Ok(out)
}

#[cfg(not(windows))]
fn append_arg(args: &mut Vec<Unit>, arg: &[Unit]) -> Result<(), Error> {
    args.try_reserve(arg.len().saturating_add(1))?;
    args.extend_from_slice(arg);
    args.push(NUL);
    Ok(())
}

#[cfg(windows)]
fn append_arg(args: &mut Vec<Unit>, arg: &[Unit]) -> Result<(), Error> {
    // At worst every character is escaped, inside quotes, after a space.
    args.try_reserve(arg.len().saturating_mul(2).saturating_add(3))?;
    args.push(u16::from(b' '));
    quote(args, arg);
    Ok(())
}

/// Appends `arg` so that `CommandLineToArgvW` reads it back unchanged:
/// backslashes are literal except before a quotation mark, where each pair
/// is one backslash and an odd one escapes the mark.
#[cfg(any(windows, test))]
fn quote(out: &mut Vec<u16>, arg: &[u16]) {
    const QUOTE: u16 = 0x22;
    const BACKSLASH: u16 = 0x5c;
    // Space, tab, line feed, vertical tab and the mark itself.
    let quoted = arg.is_empty() || arg.iter().any(|unit| [0x20, 9, 10, 11, QUOTE].contains(unit));
    if !quoted {
        out.extend_from_slice(arg);
        return;
    }
    out.push(QUOTE);
    let mut backslashes = 0_usize;
    for &unit in arg {
        if unit == QUOTE {
            out.extend(core::iter::repeat_n(BACKSLASH, backslashes.saturating_add(1)));
        }
        backslashes = if unit == BACKSLASH { backslashes.saturating_add(1) } else { 0 };
        out.push(unit);
    }
    out.extend(core::iter::repeat_n(BACKSLASH, backslashes));
    out.push(QUOTE);
}

/// Whether Windows hands `program` to `cmd.exe`. It ignores trailing dots
/// and spaces.
#[cfg(any(windows, test))]
fn is_batch(program: &str) -> bool {
    let name = program.trim_end_matches(['.', ' ']).as_bytes();
    name.last_chunk::<4>()
        .is_some_and(|end| end.eq_ignore_ascii_case(b".bat") || end.eq_ignore_ascii_case(b".cmd"))
}

/// Sets `name` in a block of `NAME=value` entries that each end in NUL.
/// Windows wants them sorted by name.
fn set_env(block: &mut Vec<Unit>, name: &[Unit], value: &[Unit]) -> Result<(), Error> {
    // Windows keeps per-drive directories in names that start with `=`.
    if name.is_empty() || name.iter().skip(1).any(|&unit| unit == EQUALS) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let len = name.len().saturating_add(value.len()).saturating_add(2);
    block.try_reserve(len)?;
    let mut at = 0_usize;
    while let Some(rest) = block.get(at..).filter(|rest| !rest.is_empty()) {
        let entry = rest.split(|&unit| unit == NUL).next().unwrap_or(rest);
        let end = at.saturating_add(entry.len()).saturating_add(1);
        let equals = entry.iter().skip(1).position(|&unit| unit == EQUALS);
        let named = equals.map_or(entry, |equals| entry.split_at(equals.saturating_add(1)).0);
        match compare_names(named, name) {
            core::cmp::Ordering::Less => at = end,
            core::cmp::Ordering::Equal => {
                block.drain(at..end);
                break;
            }
            core::cmp::Ordering::Greater => break,
        }
    }
    block.extend_from_slice(name);
    block.push(EQUALS);
    block.extend_from_slice(value);
    block.push(NUL);
    if let Some(tail) = block.get_mut(at..) {
        tail.rotate_right(len);
    }
    Ok(())
}

#[cfg(not(windows))]
fn compare_names(left: &[Unit], right: &[Unit]) -> core::cmp::Ordering {
    left.cmp(right)
}

/// The system's own order for variable names.
#[cfg(windows)]
fn compare_names(left: &[Unit], right: &[Unit]) -> core::cmp::Ordering {
    crate::sys::os::spawn::compare_ignoring_case(left, right)
}

#[cfg(test)]
#[path = "../tests/unit/portable/spawn.rs"]
mod tests;
