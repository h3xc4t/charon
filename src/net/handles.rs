//! Reusable storage for a Unix descriptor message.

#![allow(unsafe_code, reason = "own a stable allocation for receive output")]

use core::ptr::NonNull;

use crate::op::HandleList;

/// What one Unix descriptor receive consumed.
#[derive(Debug)]
pub enum HandleReceipt {
    /// A complete one-byte marker and the descriptors carried with it.
    Message {
        /// The marker byte sent by the peer.
        marker: u8,
        /// Owned descriptors, all closed on exec (on macOS, marked after
        /// receipt under `Quirks::RECV_HANDLES_LATE_CLOEXEC`).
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

/// Reusable storage for the result of a Unix descriptor receive.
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
    #[must_use]
    pub fn new() -> Self {
        Self { receipt: Box::into_non_null(Box::new(None)) }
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

impl Default for HandleBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for HandleBuf {
    fn drop(&mut self) {
        // SAFETY: the pointer came from Box::into_non_null and only this owner frees it.
        drop(unsafe { Box::from_non_null(self.receipt) });
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RawHandleBuf(
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal)),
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
    #[cfg(any(target_os = "linux", target_os = "freebsd", darwin_msg_nosignal))]
    pub(crate) unsafe fn publish(mut self, receipt: HandleReceipt) {
        // SAFETY: the driver receives exclusive access until the terminal event.
        *unsafe { self.0.as_mut() } = Some(receipt);
    }
}
