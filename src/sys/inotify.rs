//! Linux `inotify(7)` watch table for [`SyscallOp::WatchVnode`](crate::op::SyscallOp::WatchVnode).
//!
//! Used by both the `epoll` and `io_uring` drivers so vnode watch identity,
//! duplicate-target unioning, cancellation isolation, overflow handling and
//! pre-reserved event storage stay identical on both Linux primaries.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use core::mem::size_of;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use rustix::fs::{FileType, fstat};
use rustix::io::Errno;

use super::{Event, HeldDescriptor, Start, Target};
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::VnodeEvents;
use crate::slots::BySlot;

#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct EventHeader {
    wd: i32,
    mask: u32,
    cookie: u32,
    len: u32,
}

const _: () = {
    assert!(size_of::<EventHeader>() == size_of::<libc::inotify_event>());
    assert!(
        core::mem::offset_of!(EventHeader, len) == core::mem::offset_of!(libc::inotify_event, len)
    );
};

/// Pre-allocated read buffer size for draining `inotify_event` records.
const EVENT_BUF_LEN: usize = 4096;

#[derive(Debug)]
struct WatchEntry {
    wd: i32,
    events: VnodeEvents,
    is_dir: bool,
    initial_size: Option<u64>,
    descriptor: HeldDescriptor,
}

/// Manages one `inotify` instance and its active one-shot `WatchVnode` slots.
pub(crate) struct Inotify {
    fd: OwnedFd,
    buf: Box<[u8; EVENT_BUF_LEN]>,
    watches: BySlot<WatchEntry>,
    active: usize,
}

impl core::fmt::Debug for Inotify {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Inotify")
            .field("fd", &self.fd)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl Inotify {
    /// Creates an `inotify` descriptor and reserves its event buffer and slot
    /// table before any watch is armed.
    pub(crate) fn new(capacity: usize) -> Result<Self, Error> {
        // SAFETY: `inotify_init1` takes only flag bits and returns a fresh fd or -1.
        let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw < 0 {
            return Err(last_errno().into());
        }
        // SAFETY: `raw` is a fresh owned file descriptor returned by `inotify_init1`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            fd,
            buf: crate::fallible::boxed_array(|_| 0)?,
            watches: BySlot::new(capacity)?,
            active: 0,
        })
    }

    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.active == 0
    }

    /// Arms a one-shot vnode watch on `target`.
    pub(crate) fn start(
        &mut self,
        cookie: CompletionCookie,
        target: Target<'_>,
        events: VnodeEvents,
    ) -> Start {
        let stat = match fstat(target.descriptor) {
            Ok(stat) => stat,
            Err(errno) => return Start::Rejected(errno.into()),
        };
        let file_type = FileType::from_raw_mode(stat.st_mode);
        let is_dir = match file_type {
            FileType::RegularFile | FileType::Fifo => false,
            FileType::Directory => true,
            FileType::Symlink
            | FileType::Socket
            | FileType::CharacterDevice
            | FileType::BlockDevice
            | FileType::Unknown => return Start::Rejected(Error::new(ErrorKind::InvalidInput)),
        };
        let initial_size = (!is_dir).then(|| u64::try_from(stat.st_size).unwrap_or(0));
        let descriptor = match target.duplicate() {
            Ok(desc) => desc,
            Err(err) => return Start::Rejected(err),
        };
        let mut path_buf = [0u8; 32];
        let Some(path_ptr) = format_proc_fd(descriptor.borrow().as_raw_fd(), &mut path_buf) else {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        };
        let mask = to_inotify_mask(events, is_dir);
        // SAFETY: `self.fd` is live and `path_ptr` is NUL-terminated.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), path_ptr, mask) };
        if wd < 0 {
            return Start::Rejected(last_errno().into());
        }
        let entry = WatchEntry { wd, events, is_dir, initial_size, descriptor };
        if self.watches.insert(cookie, entry).is_err() {
            if !self.has_wd(wd) {
                // SAFETY: `self.fd` is live and `wd` was just created with no other owner.
                unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
            }
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        self.active = self.active.saturating_add(1);
        // If another watch already targeted this inode, `inotify_add_watch`
        // replaced its mask; restore the union across all active slots on `wd`.
        let union_mask = self.union_mask_for(wd);
        if union_mask != mask {
            // SAFETY: `self.fd` is live and `path_ptr` is NUL-terminated.
            let _ = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), path_ptr, union_mask) };
        }
        Start::Accepted
    }

    /// Cancels the watch at `cookie` without disturbing competing watches on the
    /// same inode.
    pub(crate) fn cancel(&mut self, cookie: CompletionCookie) -> Option<Event> {
        let entry = self.watches.remove(cookie)?;
        self.active = self.active.saturating_sub(1);
        self.sync_wd_after_remove(entry.wd);
        Some(Event::canceled(cookie))
    }

    /// Drains all currently readable `inotify_event` records and emits terminal
    /// completions for matching watches.
    pub(crate) fn drain(&mut self, out: &mut VecDeque<Event>) {
        loop {
            match rustix::io::read(&self.fd, &mut *self.buf) {
                Ok(n) if n > 0 => self.process_bytes(n, out),
                Ok(_) | Err(_) => break,
            }
        }
    }

    fn process_bytes(&mut self, len: usize, out: &mut VecDeque<Event>) {
        let header_size = size_of::<libc::inotify_event>();
        let mut offset = 0usize;
        while let Some(rest) = self.buf.get(offset..len) {
            let Some(ev) = crate::abi::prefix::<EventHeader>(rest) else {
                break;
            };
            let Ok(name_len) = usize::try_from(ev.len) else { break };
            let Some(step) = header_size.checked_add(name_len).filter(|&n| n <= rest.len()) else {
                break;
            };
            let Some(next) = offset.checked_add(step) else { break };
            offset = next;
            if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                self.complete_all_overflow(out);
                return;
            }
            self.dispatch_event(ev.wd, ev.mask, out);
        }
    }

    fn complete_all_overflow(&mut self, out: &mut VecDeque<Event>) {
        let slots = self.watches.capacity();
        for index in 0..slots {
            if let Some((cookie, entry)) = self.watches.remove_slot(index) {
                self.active = self.active.saturating_sub(1);
                // SAFETY: `self.fd` is live; best-effort cleanup on overflow.
                unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), entry.wd) };
                out.push_back(Event::new(cookie, Ok(VnodeEvents::REVOKE.bits())));
            }
        }
    }

    fn dispatch_event(&mut self, wd: i32, mask: u32, out: &mut VecDeque<Event>) {
        let mut removed_any = false;
        let slots = self.watches.capacity();
        for index in 0..slots {
            let Some((cookie, entry)) = self.watches.get_slot(index) else {
                continue;
            };
            if entry.wd != wd {
                continue;
            }
            let seen = translate_mask(mask, entry);
            if seen.is_empty() {
                continue;
            }
            let _ = self.watches.remove_slot(index);
            self.active = self.active.saturating_sub(1);
            removed_any = true;
            out.push_back(Event::new(cookie, Ok(seen.bits())));
        }
        if removed_any && (mask & libc::IN_IGNORED == 0) {
            self.sync_wd_after_remove(wd);
        }
    }

    fn has_wd(&self, wd: i32) -> bool {
        (0..self.watches.capacity())
            .any(|i| self.watches.get_slot(i).is_some_and(|(_, e)| e.wd == wd))
    }

    fn union_mask_for(&self, wd: i32) -> u32 {
        let mut mask = 0u32;
        for i in 0..self.watches.capacity() {
            if let Some((_, entry)) = self.watches.get_slot(i)
                && entry.wd == wd
            {
                mask |= to_inotify_mask(entry.events, entry.is_dir);
            }
        }
        mask
    }

    fn sync_wd_after_remove(&self, wd: i32) {
        let mut remaining_fd = None;
        let mut union_mask = 0u32;
        for i in 0..self.watches.capacity() {
            if let Some((_, entry)) = self.watches.get_slot(i)
                && entry.wd == wd
            {
                union_mask |= to_inotify_mask(entry.events, entry.is_dir);
                remaining_fd = Some(entry.descriptor.borrow().as_raw_fd());
            }
        }
        if let Some(raw_fd) = remaining_fd {
            let mut path_buf = [0u8; 32];
            if let Some(path_ptr) = format_proc_fd(raw_fd, &mut path_buf) {
                // SAFETY: `self.fd` is live and `path_ptr` is NUL-terminated.
                let _ =
                    unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), path_ptr, union_mask) };
            }
        } else {
            // SAFETY: `self.fd` is live and no remaining slot references `wd`.
            unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
        }
    }
}

fn to_inotify_mask(events: VnodeEvents, is_dir: bool) -> u32 {
    let mut mask = libc::IN_UNMOUNT;
    if events.contains(VnodeEvents::WRITE) {
        mask |= libc::IN_MODIFY;
        if is_dir {
            mask |= libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO;
        }
    }
    if events.contains(VnodeEvents::EXTEND) {
        mask |= libc::IN_MODIFY;
    }
    if events.intersects(VnodeEvents::ATTRIB | VnodeEvents::LINK) {
        mask |= libc::IN_ATTRIB;
    }
    if events.contains(VnodeEvents::DELETE) {
        mask |= libc::IN_DELETE_SELF;
    }
    if events.contains(VnodeEvents::RENAME) {
        mask |= libc::IN_MOVE_SELF;
    }
    mask
}

fn translate_mask(mask: u32, entry: &WatchEntry) -> VnodeEvents {
    let mut seen = VnodeEvents::empty();
    let dir_write = libc::IN_MODIFY
        | libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO;
    if (entry.is_dir && (mask & dir_write != 0)) || (!entry.is_dir && (mask & libc::IN_MODIFY != 0))
    {
        seen |= VnodeEvents::WRITE;
        if let Some(initial) = entry.initial_size
            && fstat(entry.descriptor.borrow())
                .ok()
                .and_then(|s| u64::try_from(s.st_size).ok())
                .is_some_and(|now| now > initial)
        {
            seen |= VnodeEvents::EXTEND;
        }
    }
    if mask & libc::IN_ATTRIB != 0 {
        seen |= VnodeEvents::ATTRIB | VnodeEvents::LINK;
    }
    if mask & libc::IN_DELETE_SELF != 0 {
        seen |= VnodeEvents::DELETE;
    }
    if mask & libc::IN_MOVE_SELF != 0 {
        seen |= VnodeEvents::RENAME;
    }
    if mask & (libc::IN_UNMOUNT | libc::IN_IGNORED) != 0 {
        seen |= VnodeEvents::REVOKE;
    }
    seen.intersection(entry.events.union(VnodeEvents::REVOKE))
}

fn format_proc_fd(raw_fd: i32, buf: &mut [u8; 32]) -> Option<*const libc::c_char> {
    use core::fmt::Write as _;
    struct BufWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl core::fmt::Write for BufWriter<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let end = self.pos.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
            let dst = self.buf.get_mut(self.pos..end).ok_or(core::fmt::Error)?;
            dst.copy_from_slice(bytes);
            self.pos = end;
            Ok(())
        }
    }
    let mut writer = BufWriter { buf, pos: 0 };
    write!(writer, "/proc/self/fd/{raw_fd}\0").ok()?;
    Some(buf.as_ptr().cast())
}

fn last_errno() -> Errno {
    Errno::from_raw_os_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL))
}
