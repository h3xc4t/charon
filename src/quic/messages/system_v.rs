//! Paired System V message queues.
#![allow(unsafe_code, reason = "System V message queue calls")]

use core::ffi::{c_int, c_long, c_void};

use rustix::io::Errno;

use super::{check_packet, invalid};
use crate::error::{Error, ErrorKind};
use crate::quic::PACKET_LIMIT;

/// The one message type in use. The kernel requires a positive one.
const KIND: c_long = 0x4301;

/// `struct msgbuf`. One byte longer than a packet, to tell a message that was
/// cut short.
#[repr(C)]
struct Message {
    kind: c_long,
    bytes: [u8; PACKET_LIMIT + 1],
}

// sys/msg.h. The libc crate lacks these on macOS.
#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn msgget(key: libc::key_t, flags: c_int) -> c_int;
    fn msgsnd(id: c_int, message: *const c_void, len: usize, flags: c_int) -> c_int;
    fn msgrcv(id: c_int, message: *mut c_void, len: usize, kind: c_long, flags: c_int) -> isize;
    fn msgctl(id: c_int, command: c_int, status: *mut c_void) -> c_int;
}
#[cfg(not(target_os = "macos"))]
use libc::{msgctl, msgget, msgrcv, msgsnd};

/// `MSG_NOERROR`: cut a message that is too long. Without it the message would
/// stay at the head of the queue.
#[cfg(target_os = "macos")]
const CUT: c_int = 0o10_000;
#[cfg(not(target_os = "macos"))]
const CUT: c_int = libc::MSG_NOERROR;

#[cfg(not(target_os = "macos"))]
type Status = libc::msqid_ds;
/// `struct msqid_ds`.
#[cfg(target_os = "macos")]
#[repr(C, packed(4))]
struct Status {
    permissions: [u32; 6],
    messages: [i32; 2],
    used: u64,
    count: u64,
    msg_qbytes: u64,
    rest: [u32; 15],
}
#[cfg(target_os = "macos")]
const _: () =
    assert!(size_of::<Status>() == 116 && core::mem::offset_of!(Status, msg_qbytes) == 48);

/// A pair of System V message queues between two processes. Use with
/// [`crate::quic::LocalMode::Record`].
///
/// One process creates the pair, the other opens it by its IDs. Each queue
/// carries one direction. Only processes of the creator's user, or privileged
/// ones, can use them. Whoever knows the IDs can take and add packets, so
/// give them to one peer.
///
/// Dropping either end removes both queues with the packets in them, which
/// the other end sees. A process that crashes leaves them until
/// [`Self::remove`], `ipcrm` or a restart. A queue has no descriptor and no
/// readiness: poll it on a timer.
#[derive(Debug)]
pub struct SystemVQueues {
    sender: c_int,
    receiver: c_int,
    /// A queue is gone, and this end has removed the other one.
    gone: bool,
}

impl SystemVQueues {
    /// Create both queues and return the IDs to pass to the peer's
    /// [`Self::open`].
    ///
    /// # Errors
    /// Creates nothing. `InvalidInput` or `LimitReached` if the system's
    /// limits (`msgmax`, `msgmnb`) allow no message of 1200 bytes, and
    /// `WouldBlock` if the queues of all processes leave no room for one.
    /// `Unsupported` if the kernel has no such queues. Otherwise the OS error:
    /// `ENOSPC` if there are too many queues.
    pub fn create() -> Result<(Self, [i32; 2]), Error> {
        let sender = new_queue()?;
        // Dropping `pair` removes what exists.
        let mut pair = Self { sender, receiver: sender, gone: false };
        pair.receiver = new_queue()?;
        for id in [pair.sender, pair.receiver] {
            // Each system states its limits elsewhere. A message shows them all.
            let mut message = Message { kind: KIND, bytes: [0; PACKET_LIMIT + 1] };
            send(id, &message, PACKET_LIMIT)?;
            receive(id, &mut message)?;
        }
        let ids = [pair.sender, pair.receiver];
        Ok((pair, ids))
    }

    /// Open the pair another process created. From now on this end removes it
    /// too.
    ///
    /// # Errors
    /// Removes nothing. `NotFound` if either queue is gone. `InvalidInput` for
    /// equal IDs or a queue with no room for 1200 bytes. Otherwise the OS error.
    pub fn open([receiver, sender]: [i32; 2]) -> Result<Self, Error> {
        if receiver == sender {
            return Err(invalid());
        }
        check_queue(receiver)?;
        check_queue(sender)?;
        Ok(Self { sender, receiver, gone: false })
    }

    /// Remove the pair a crashed process left. Ends that use it see it go.
    ///
    /// # Errors
    /// The OS error of the last queue that could not be removed, `EINVAL` if it
    /// was gone. The other one is removed all the same.
    pub fn remove(ids: [i32; 2]) -> Result<(), Error> {
        let [first, second] = ids.map(remove);
        second.and(first)
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// Sends nothing. `ConnectionReset` if the queues were removed and
    /// `NotConnected` ever after: drop the path. `WouldBlock` means the queue
    /// is full, or the queues of all processes together are. Retry on a timer.
    /// `InvalidInput` for a packet that is empty or above the carrier
    /// limit. Otherwise the OS error.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        check_packet(packet)?;
        let mut message = Message { kind: KIND, bytes: [0; PACKET_LIMIT + 1] };
        message.bytes.get_mut(..packet.len()).ok_or_else(invalid)?.copy_from_slice(packet);
        self.check_gone()?;
        send(self.sender, &message, packet.len()).map_err(|error| self.fail(error))
    }

    /// Read one packet without waiting. Retain the returned bytes if the
    /// carrier is busy.
    ///
    /// # Errors
    /// `ConnectionReset` and `NotConnected` as for [`Self::send`].
    /// `InvalidInput` for a buffer below [`PACKET_LIMIT`], or a message that is
    /// empty, too long or of another type. A refused message is gone: read on.
    /// `WouldBlock` if there is no message. Otherwise the OS error.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let buffer = buffer.get_mut(..PACKET_LIMIT).ok_or_else(invalid)?;
        let mut message = Message { kind: 0, bytes: [0; PACKET_LIMIT + 1] };
        self.check_gone()?;
        let len = receive(self.receiver, &mut message).map_err(|error| self.fail(error))?;
        let packet = message.bytes.get(..len).ok_or_else(invalid)?;
        check_packet(packet)?;
        if message.kind != KIND {
            return Err(invalid());
        }
        let buffer = buffer.get_mut(..len).ok_or_else(invalid)?;
        buffer.copy_from_slice(packet);
        Ok(buffer)
    }

    const fn check_gone(&self) -> Result<(), Error> {
        if self.gone { Err(Error::new(ErrorKind::NotConnected)) } else { Ok(()) }
    }

    fn fail(&mut self, error: Errno) -> Error {
        if !is_gone(error) {
            return error.into();
        }
        // Remove the other queue now: later its ID may name another one.
        self.remove_both();
        self.gone = true;
        Error::with_os_code(ErrorKind::ConnectionReset, error.raw_os_error())
    }

    fn remove_both(&self) {
        for id in [self.sender, self.receiver] {
            // A failure means that the peer removed it first.
            let _gone = remove(id);
        }
    }
}

impl Drop for SystemVQueues {
    fn drop(&mut self) {
        if !self.gone {
            self.remove_both();
        }
    }
}

/// The queue was removed, now or before the call.
const fn is_gone(error: Errno) -> bool {
    matches!(error, Errno::INVAL | Errno::IDRM)
}

fn last() -> Errno {
    Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO)
}

/// The queue exists and has room for a packet.
fn check_queue(id: c_int) -> Result<(), Error> {
    // SAFETY: all-zero is a valid `msqid_ds`.
    let mut status: Status = unsafe { core::mem::zeroed() };
    // SAFETY: the kernel writes one `msqid_ds` to `status`.
    if unsafe { msgctl(id, libc::IPC_STAT, (&raw mut status).cast()) } < 0 {
        let error = last();
        return Err(if is_gone(error) {
            Error::with_os_code(ErrorKind::NotFound, error.raw_os_error())
        } else {
            error.into()
        });
    }
    // More than `usize` holds is room enough.
    let small = usize::try_from(status.msg_qbytes).is_ok_and(|room| room < PACKET_LIMIT);
    if small { Err(invalid()) } else { Ok(()) }
}

fn new_queue() -> Result<c_int, Error> {
    // SAFETY: takes no pointers. A private key always makes a new queue.
    let id = unsafe { msgget(libc::IPC_PRIVATE, libc::IPC_CREAT | libc::IPC_EXCL | 0o600) };
    if id < 0 { Err(last().into()) } else { Ok(id) }
}

fn remove(id: c_int) -> Result<(), Error> {
    // SAFETY: `IPC_RMID` ignores the pointer.
    let result = unsafe { msgctl(id, libc::IPC_RMID, core::ptr::null_mut()) };
    if result < 0 { Err(last().into()) } else { Ok(()) }
}

fn send(id: c_int, message: &Message, len: usize) -> Result<(), Errno> {
    debug_assert!(len <= PACKET_LIMIT);
    let message: *const Message = message;
    // SAFETY: the kernel reads the type and `len` bytes, which `message` has.
    let result = unsafe { msgsnd(id, message.cast::<c_void>(), len, libc::IPC_NOWAIT) };
    if result < 0 { Err(last()) } else { Ok(()) }
}

/// Take the first message of any type and return its length, at most
/// `PACKET_LIMIT + 1`.
fn receive(id: c_int, message: &mut Message) -> Result<usize, Errno> {
    let len = message.bytes.len();
    let message: *mut Message = message;
    // SAFETY: the kernel writes the type and at most `len` bytes to `message`.
    let len = unsafe { msgrcv(id, message.cast::<c_void>(), len, 0, libc::IPC_NOWAIT | CUT) };
    usize::try_from(len).map_err(|_| match last() {
        Errno::NOMSG => Errno::AGAIN,
        error => error,
    })
}
