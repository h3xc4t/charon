//! Reusable storage for a descriptor message.

#![allow(unsafe_code, reason = "own a stable allocation for receive output")]

use core::ptr::NonNull;

use crate::op::HandleList;

/// What one descriptor receive consumed.
#[cfg_attr(
    windows,
    expect(
        clippy::large_enum_variant,
        reason = "caller-allocated receive storage keeps the list inline"
    )
)]
#[derive(Debug)]
pub enum HandleReceipt {
    /// A complete one-byte marker and the descriptors carried with it.
    Message {
        /// The marker byte sent by the peer.
        marker: u8,
        /// Owned descriptors. Unix copies close on exec (on macOS
        /// and Solaris, marked after receipt under `Quirks::RECV_HANDLES_LATE_CLOEXEC`).
        /// Windows ordinary copies are non-inheritable. Sockets have
        /// inheritance cleared during adoption under Q14.
        handles: HandleList,
    },
    /// The payload or control data was truncated. All delivered handles
    /// were closed; on macOS under `Quirks::RECV_HANDLES_LATE_CLOEXEC`,
    /// descriptors the kernel kept out of the control buffer may stay open.
    Truncated {
        /// The first payload byte, if the kernel returned one.
        marker: Option<u8>,
    },
    /// End of stream or an empty datagram. No handles were kept.
    NoMarker,
}

/// Reusable storage for the result of a descriptor receive.
#[derive(Debug)]
pub struct HandleBuf {
    receipt: NonNull<Option<HandleReceipt>>,
}

// SAFETY: moving the sole owner moves access to the result. There is no
// in-flight writer while callers have the owner, and HandleReceipt is Send.
unsafe impl Send for HandleBuf {}

// SAFETY: shared public access cannot reach any part of the allocation.
// The driver only publishes while the engine owns the buffer.
unsafe impl Sync for HandleBuf {}

impl HandleBuf {
    /// Allocate one empty result slot for reuse across receives.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the allocator refuses.
    pub fn try_new() -> Result<Self, crate::error::Error> {
        Ok(Self { receipt: Box::into_non_null(crate::fallible::boxed(None)?) })
    }

    /// Remove the most recent receipt, leaving the buffer empty.
    pub const fn take(&mut self) -> Option<HandleReceipt> {
        // SAFETY: the allocation is live and only this borrow can reach it.
        unsafe { self.receipt.as_mut() }.take()
    }

    pub(crate) const fn raw(&self) -> RawHandleBuf {
        RawHandleBuf(self.receipt)
    }
}

impl Drop for HandleBuf {
    fn drop(&mut self) {
        // SAFETY: the pointer came from Box::into_non_null and only this owner frees it.
        drop(unsafe { Box::from_non_null(self.receipt) });
    }
}

/// One Windows receive whose caller vouches for the peer's handle ownership.
#[cfg(windows)]
#[derive(Debug)]
pub struct WinHandleReceive<'e, 'fd> {
    pub(crate) target: crate::op::TargetDescriptor<'e, 'fd>,
    pub(crate) buf: HandleBuf,
    pub(crate) accept_sockets: bool,
}

#[cfg(windows)]
impl<'e, 'fd> WinHandleReceive<'e, 'fd> {
    /// Authorize adoption for one record from the selected transport.
    ///
    /// # Safety
    ///
    /// The caller must ensure the transport is exclusively framed for this
    /// receive. Each encoded value must be a fresh non-inheritable ordinary
    /// handle belonging solely to the receiver. The peer and any other
    /// threads must neither close nor use those handles after transfer.
    #[must_use]
    pub const unsafe fn new(target: crate::op::TargetDescriptor<'e, 'fd>, buf: HandleBuf) -> Self {
        Self { target, buf, accept_sockets: false }
    }

    /// Authorize a framed Windows receive of ordinary handles and sockets.
    /// The engine also requires `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK`.
    ///
    /// # Safety
    ///
    /// The peer must transfer fresh receiver-owned handles exclusively on
    /// the framed connection, as for [`Self::new`]. Each socket record must
    /// be the peer's unmodified Winsock provider output for that socket
    /// and receiver. A socket can be inherited before adoption.
    #[must_use]
    pub const unsafe fn with_sockets(
        target: crate::op::TargetDescriptor<'e, 'fd>,
        buf: HandleBuf,
    ) -> Self {
        Self { target, buf, accept_sockets: true }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RawHandleBuf(
    #[cfg_attr(
        not(any(
            windows,
            target_os = "linux",
            all(kqueue, not(target_vendor = "apple")),
            darwin_msg_nosignal,
            event_ports
        )),
        expect(dead_code, reason = "only Unix readiness drivers receive rights")
    )]
    NonNull<Option<HandleReceipt>>,
);

impl RawHandleBuf {
    /// Publish the result at terminal readiness.
    ///
    /// # Safety
    ///
    /// The engine owns the live buffer and neither references nor other
    /// writers can reach its allocation until completion.
    #[cfg(any(
        windows,
        target_os = "linux",
        all(kqueue, not(target_vendor = "apple")),
        darwin_msg_nosignal,
        event_ports
    ))]
    pub(crate) unsafe fn publish(mut self, receipt: HandleReceipt) {
        // SAFETY: the driver receives exclusive access until the terminal event.
        *unsafe { self.0.as_mut() } = Some(receipt);
    }
}
