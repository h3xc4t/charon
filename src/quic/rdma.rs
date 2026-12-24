//! QUIC packets as messages of a reliable RDMA connection.

use std::os::fd::{AsFd, BorrowedFd};

use super::PACKET_LIMIT;
use crate::error::{Error, ErrorKind};
use crate::net::RdmaConnection;

/// Bytes before the packet: how many messages the sender has taken, big-endian, modulo
/// 2^32.
const HEADER: usize = 4;

/// Who may send how much. The connection fails if a message finds no free one at the
/// peer, so each end counts what the peer has not taken yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Credits {
    /// Messages this end and the peer offer.
    own: u32,
    peer: u32,
    /// Messages sent, and how many of those the peer said it took.
    sent: u32,
    heard: u32,
    /// Messages taken, and how many of those the peer was told of.
    taken: u32,
    told: u32,
}

impl Credits {
    /// With fewer messages two ends could answer each other's reports forever.
    const MIN: u32 = 4;

    fn new(own: u32, peer: u32) -> Option<Self> {
        let enough = own >= Self::MIN && peer >= Self::MIN;
        enough.then_some(Self { own, peer, sent: 0, heard: 0, taken: 0, told: 0 })
    }

    const fn under_way(&self) -> u32 {
        self.sent.wrapping_sub(self.heard)
    }

    /// Whether a packet may go. The peer's last free message is kept for a report.
    const fn may_send(&self) -> bool {
        self.under_way() < self.peer.strict_sub(1)
    }

    /// Whether the peer needs a report, and has a message for it.
    const fn must_report(&self) -> bool {
        self.taken.wrapping_sub(self.told) >= self.own / 2 && self.under_way() < self.peer
    }

    /// A message with the count [`Self::taken`] is on its way.
    const fn sent(&mut self) {
        self.sent = self.sent.wrapping_add(1);
        self.told = self.taken;
    }

    /// Took a message in which the peer says how many it took.
    const fn received(&mut self, count: u32) -> Result<(), Error> {
        if count.wrapping_sub(self.heard) > self.under_way() {
            return Err(Error::new(ErrorKind::InvalidData));
        }
        self.heard = count;
        self.taken = self.taken.wrapping_add(1);
        Ok(())
    }
}

/// QUIC packets over an [`RdmaConnection`]. Use with [`super::LocalMode::Record`]. Both
/// ends need this carrier.
///
/// Each end reports how many messages it took, with its packets or in a message of its
/// own, so that neither sends more than the other has room for.
#[derive(Debug)]
pub struct RdmaLink {
    connection: RdmaConnection,
    credits: Credits,
}

/// Use only for readiness, after [`RdmaLink::arm`].
impl AsFd for RdmaLink {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }
}

impl RdmaLink {
    /// The least [`RdmaConfig::message_size`](crate::net::RdmaConfig::message_size) of
    /// either end.
    pub const MESSAGE_SIZE: usize = HEADER + PACKET_LIMIT;

    /// Use a connection on which nothing was sent or received yet.
    ///
    /// # Errors
    /// Returns the connection with `InvalidInput` if an end takes messages shorter than
    /// [`Self::MESSAGE_SIZE`] or offers fewer than four.
    #[expect(clippy::result_large_err, reason = "a refusal returns the connection intact")]
    pub fn new(connection: RdmaConnection) -> Result<Self, (Error, RdmaConnection)> {
        let (own, peer) = connection.offered();
        let long = usize::try_from(connection.limit()).is_ok_and(|len| len >= Self::MESSAGE_SIZE);
        match Credits::new(own, peer) {
            Some(credits) if long => Ok(Self { connection, credits }),
            _ => Err((Error::new(ErrorKind::InvalidInput), connection)),
        }
    }

    /// Have the descriptor become readable when the next message arrives. Then call
    /// [`Self::recv`] until it returns `WouldBlock` before waiting.
    ///
    /// # Errors
    /// The connection's first error, or the OS error: drop the path.
    pub fn arm(&mut self) -> Result<(), Error> {
        self.connection.arm()
    }

    /// Attempt one nonblocking send. Advance the carrier only on success.
    ///
    /// # Errors
    /// `InvalidInput` for a packet that is empty or over [`PACKET_LIMIT`].
    /// `WouldBlock` means that the peer has no room or the device has every message:
    /// retry after [`Self::recv`], and on a timer. Other errors end the connection:
    /// drop the path.
    pub fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        if packet.is_empty() || packet.len() > PACKET_LIMIT {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        if self.credits.may_send() && self.post(packet)? {
            return Ok(());
        }
        Err(Error::new(ErrorKind::WouldBlock))
    }

    /// Read one packet without waiting. Retain the returned bytes if the carrier is
    /// busy.
    ///
    /// # Errors
    /// `InvalidInput` for a buffer below [`PACKET_LIMIT`]. `WouldBlock` means no packet
    /// waits. `InvalidData` for a peer that breaks the format. That and any other error
    /// end the connection: drop the path.
    pub fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        if buffer.len() < PACKET_LIMIT {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let broken = || Error::new(ErrorKind::InvalidData);
        // The peer has no more messages than this under way until it gets a report.
        for _ in 0..=self.credits.own {
            let Some(message) = self.connection.next_received()? else {
                self.report()?;
                return Err(Error::new(ErrorKind::WouldBlock));
            };
            let (count, packet) = message.bytes().split_first_chunk().ok_or_else(broken)?;
            let (count, len) = (u32::from_be_bytes(*count), packet.len());
            if len > PACKET_LIMIT {
                return Err(broken());
            }
            buffer.get_mut(..len).ok_or_else(broken)?.copy_from_slice(packet);
            drop(message);
            self.credits.received(count)?;
            if len > 0 {
                self.report()?;
                return buffer.get(..len).ok_or_else(broken);
            }
        }
        Err(broken())
    }

    /// Whether neither this end nor the peer has a report to send.
    #[cfg(test)]
    pub(crate) const fn is_idle(&self) -> bool {
        !self.credits.must_report() && self.credits.under_way() <= 1
    }

    /// Tell the peer of the messages taken, if it needs that and one is free. Otherwise
    /// the next call of [`Self::recv`] tries again.
    fn report(&mut self) -> Result<(), Error> {
        if self.credits.must_report() {
            self.post(&[])?;
        }
        Ok(())
    }

    /// Send `packet` after the header. `false` means that no message is free.
    fn post(&mut self, packet: &[u8]) -> Result<bool, Error> {
        let Some(mut message) = self.connection.next_message()? else { return Ok(false) };
        let len = HEADER.strict_add(packet.len());
        let bytes = message.bytes_mut()?.get_mut(..len);
        let (count, rest) = bytes
            .and_then(<[u8]>::split_first_chunk_mut::<HEADER>)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
        *count = self.credits.taken.to_be_bytes();
        rest.copy_from_slice(packet);
        message.send(len)?;
        self.credits.sent();
        Ok(true)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/linux/quic/rdma.rs"]
mod tests;
