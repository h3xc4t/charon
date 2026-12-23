//! Packets on a serial line, which has no packet boundaries and may lose, change
//! or invent bytes.
//!
//! Consistent Overhead Byte Stuffing removes every zero byte from a packet, so a
//! zero byte always ends a frame. Whatever noise did before one, the next frame is
//! whole. There is no checksum: QUIC authenticates each packet and drops a damaged
//! one.

use super::PACKET_LIMIT;
use super::ethernet::invalid;
use crate::error::Error;

/// The most bytes that one code byte describes.
const RUN: usize = 254;

/// One QUIC packet, ready to write to a serial line.
#[derive(Clone, Debug)]
pub struct LineFrame {
    bytes: [u8; Self::LIMIT],
    len: usize,
}

impl LineFrame {
    /// Largest frame.
    pub const LIMIT: usize = 2 + PACKET_LIMIT + PACKET_LIMIT.div_ceil(RUN);

    /// Frame one packet. The leading zero ends whatever noise came before it.
    ///
    /// # Errors
    /// Rejects empty packets and packets above [`PACKET_LIMIT`].
    pub fn new(packet: &[u8]) -> Result<Self, Error> {
        if !(1..=PACKET_LIMIT).contains(&packet.len()) {
            return Err(invalid());
        }
        let mut frame = Self { bytes: [0; Self::LIMIT], len: 1 };
        // Every zero ends a run. A run of 254 bytes ends without one.
        for part in packet.split(|&byte| byte == 0) {
            let mut runs = part.chunks(RUN);
            // An empty part stands for a zero next to another or to an end.
            frame.run(runs.next().unwrap_or_default())?;
            for run in runs {
                frame.run(run)?;
            }
            // The zero after a full run needs a run of its own.
            if !part.is_empty() && part.len().is_multiple_of(RUN) {
                frame.run(&[])?;
            }
        }
        frame.len = frame.len.strict_add(1);
        Ok(frame)
    }

    /// Append a code byte and the nonzero bytes it counts.
    fn run(&mut self, run: &[u8]) -> Result<(), Error> {
        let end = self.len.strict_add(1).strict_add(run.len());
        let bytes = self.bytes.get_mut(self.len..end).ok_or_else(invalid)?;
        let (code, data) = bytes.split_first_mut().ok_or_else(invalid)?;
        *code = u8::try_from(run.len().strict_add(1)).map_err(|_| invalid())?;
        data.copy_from_slice(run);
        self.len = end;
        Ok(())
    }

    /// The bytes to write. A write may take any part of them. Write the rest later,
    /// or start the next frame instead to give this one up.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Finds packets in what a serial line delivers.
#[derive(Debug)]
pub struct LineDecoder {
    packet: [u8; PACKET_LIMIT],
    len: usize,
    state: State,
}

#[derive(Debug, Clone, Copy)]
enum State {
    /// In a damaged frame, or before the first one.
    Skip,
    /// After a zero byte.
    Start,
    /// `left` bytes of a run to come, then a zero if `zero`.
    Run { left: u8, zero: bool },
}

impl Default for LineDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LineDecoder {
    /// A decoder that waits for the first frame to start.
    #[must_use]
    pub const fn new() -> Self {
        Self { packet: [0; PACKET_LIMIT], len: 0, state: State::Skip }
    }

    /// Take bytes from the front of `input` up to the end of the next packet.
    ///
    /// `None` means that `input` is used up. Otherwise call again with what is left.
    /// Damaged frames are skipped. One with changed bytes can still pass, and
    /// [`super::Carrier::receive`] drops it.
    pub fn next(&mut self, input: &mut &[u8]) -> Option<&[u8]> {
        let mut found = None;
        while found.is_none() {
            let (&byte, rest) = input.split_first()?;
            *input = rest;
            found = self.take(byte);
        }
        self.packet.get(..found?)
    }

    /// Take one byte. Returns the packet's length if it ends one.
    fn take(&mut self, byte: u8) -> Option<usize> {
        if byte == 0 {
            let whole = matches!(self.state, State::Run { left: 0, .. }) && self.len > 0;
            let len = core::mem::take(&mut self.len);
            self.state = State::Start;
            return whole.then_some(len);
        }
        let stored = match self.state {
            State::Skip => return None,
            State::Start | State::Run { left: 0, zero: false } => Some(()),
            State::Run { left: 0, zero: true } => self.store(0),
            State::Run { left, zero } => {
                let stored = self.store(byte);
                self.state = State::Run { left: left.strict_sub(1), zero };
                return self.keep(stored);
            }
        };
        self.state = State::Run { left: byte.strict_sub(1), zero: byte != u8::MAX };
        self.keep(stored)
    }

    fn store(&mut self, byte: u8) -> Option<()> {
        *self.packet.get_mut(self.len)? = byte;
        self.len = self.len.strict_add(1);
        Some(())
    }

    /// Skip a frame that is longer than any packet.
    const fn keep(&mut self, stored: Option<()>) -> Option<usize> {
        if stored.is_none() {
            self.state = State::Skip;
        }
        None
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/quic/line.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/quic/line.rs"]
mod proofs;
