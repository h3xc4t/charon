//! Streams: operations with several completions.
//!
//! A stream has a credit of items. Without credit its operation in the engine is canceled, which
//! loses nothing, and new credit starts another one. The caller sees one operation all the time.

use core::num::NonZeroU32;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::op::{CancelEffect, FailureEffect, OwnedDescriptor, TerminalOutcome};
use charon::state::Unsubmitted;
use charon::stream::{
    StreamCanceling, StreamEvent, StreamId, StreamItem, StreamKind, StreamRunning, StreamTicket,
};

use super::{FileId, Finished, NO_MEMORY, OperationId, Output, Owner, QUEUED, copy};

/// The lowest byte of a stream's number. That of an operation is the index of its kind plus 1.
const STREAM: u64 = 0xFF;
const _: () = assert!(charon::op::SyscallOpKind::COUNT < 0xFF);

/// `ENOBUFS`: no buffer was free when data arrived for a stream of io_uring.
const NO_BUFFERS: Option<i32> = if cfg!(target_os = "linux") { Some(105) } else { None };

/// What an event has, apart from the engine that lent it.
enum Item {
    Socket(OwnedDescriptor),
    Bytes(Result<IoBuf<Heap, Unsubmitted>, Error>),
    None,
}

/// Why the host ended a stream itself.
#[derive(Clone, Copy)]
struct Cut {
    error: Error,
    /// A socket or bytes that had arrived are gone.
    lost: bool,
}

/// What of a stream runs in the engine.
enum State<'env> {
    Running(StreamTicket<'env, StreamRunning>),
    /// Canceled because it has no credit.
    Pausing(StreamTicket<'env, StreamCanceling>),
    /// Canceled because it is to end.
    Ending(StreamTicket<'env, StreamCanceling>),
    Paused,
}

struct Stream<'env> {
    kind: StreamKind,
    file: FileId,
    tag: u64,
    /// Reserved for the next socket.
    place: Option<FileId>,
    credit: u32,
    cut: Option<Cut>,
    state: State<'env>,
}

impl Stream<'_> {
    /// Whether the operation in the engine ended although the stream goes on.
    fn goes_on(&self, outcome: TerminalOutcome, item: bool) -> bool {
        match outcome {
            TerminalOutcome::Canceled(_) => true,
            // Without an item, 0 bytes are the end of the input.
            TerminalOutcome::Completed(bytes) => {
                self.kind == StreamKind::Accept || item || bytes != 0
            }
            TerminalOutcome::Failed { error, .. } => Some(error.os_code()) == NO_BUFFERS,
        }
    }
}

/// A place for a stream. The generation keeps an old number from naming a later stream.
struct Slot<'env> {
    generation: u32,
    stream: Option<Stream<'env>>,
}

/// The streams of a host.
pub(super) struct Streams<'env> {
    slots: Vec<Slot<'env>>,
    /// The index in `slots`, by the slot of the operation in the engine.
    running: Vec<usize>,
    /// Slots in use.
    count: usize,
    /// A stream has credit, but the engine had no buffer or slot for it.
    starved: bool,
}

impl<'env> Streams<'env> {
    pub(super) fn new(streams: usize, operations: usize) -> Result<Self, Error> {
        Ok(Self {
            slots: crate::fallible::vec(streams, || Slot { generation: 1, stream: None })?,
            running: crate::fallible::vec(operations, || usize::MAX)?,
            count: 0,
            starved: false,
        })
    }

    fn index(&self, operation: OperationId) -> Option<usize> {
        let index = usize::try_from((operation.0 >> 8) & 0xFF_FFFF).ok()?;
        let slot = self.slots.get(index)?;
        let same = operation.0 & 0xFF == STREAM && operation.0 >> 32 == slot.generation.into();
        (same && slot.stream.is_some()).then_some(index)
    }

    fn id(&self, index: usize) -> OperationId {
        let generation = self.slots.get(index).map_or(0, |slot| slot.generation);
        let low = u64::try_from(index).map_or(u64::MAX, |index| index << 8 | STREAM);
        OperationId(u64::from(generation) << 32 | low)
    }

    fn take(&mut self, index: usize) -> Option<Stream<'env>> {
        self.slots.get_mut(index)?.stream.take()
    }

    fn put(&mut self, index: usize, stream: Stream<'env>) {
        if let State::Running(ticket) = &stream.state
            && let Some(running) = self.running.get_mut(ticket.id().cookie().slot_index())
        {
            *running = index;
        }
        if let Some(slot) = self.slots.get_mut(index) {
            slot.stream = Some(stream);
        }
    }

    /// Whether a stream that is paused reads this file. The engine does not know of it.
    pub(super) fn holds(&self, file: FileId) -> bool {
        self.count != 0
            && self
                .slots
                .iter()
                .filter_map(|slot| slot.stream.as_ref())
                .any(|stream| stream.file == file && matches!(stream.state, State::Paused))
    }
}

pub(super) const fn is_stream(operation: OperationId) -> bool {
    operation.0 & 0xFF == STREAM
}

impl<'env> Owner<'_, 'env, '_> {
    pub(super) fn submit_stream(
        &mut self,
        kind: StreamKind,
        file: FileId,
        credit: NonZeroU32,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let free = self.streams.slots.iter().position(|slot| slot.stream.is_none());
        let index = free.ok_or(Error::new(ErrorKind::Busy))?;
        let place = if kind == StreamKind::Accept { Some(self.reserve()?) } else { None };
        let ticket = match self.launch(kind, file) {
            Ok(ticket) => ticket,
            Err(error) => {
                self.unreserve(place);
                return Err(error);
            }
        };
        let (credit, state) = (credit.get(), State::Running(ticket));
        self.streams.put(index, Stream { kind, file, tag, place, credit, cut: None, state });
        self.streams.count = self.streams.count.saturating_add(1);
        self.accepted();
        Ok(self.streams.id(index))
    }

    fn launch(
        &mut self,
        kind: StreamKind,
        file: FileId,
    ) -> Result<StreamTicket<'env, StreamRunning>, Error> {
        let target = self.target(file)?;
        match kind {
            StreamKind::Accept => self.engine.submit_accept_stream(target, None),
            StreamKind::Recv => self.engine.submit_recv_stream(target),
            StreamKind::Read => self.engine.submit_read_stream(target),
        }
    }

    fn unreserve(&mut self, place: Option<FileId>) {
        if let Some(Ok(place)) = place.map(|place| self.place(place)) {
            place.free();
        }
    }

    /// Let a stream give more items.
    pub(super) fn credit(&mut self, operation: OperationId, items: u32) -> Result<(), Error> {
        let not_found = Error::new(ErrorKind::NotFound);
        let index = self.streams.index(operation).ok_or(not_found)?;
        let mut stream = self.streams.take(index).ok_or(not_found)?;
        stream.credit = stream.credit.saturating_add(items);
        self.settle(index, stream);
        Ok(())
    }

    pub(super) fn cancel_stream(&mut self, operation: OperationId) -> Result<(), Error> {
        let index = self.streams.index(operation).ok_or(Error::new(ErrorKind::NotFound))?;
        self.end_stream(index);
        Ok(())
    }

    pub(super) fn cancel_streams(&mut self) {
        for index in 0..self.streams.slots.len() {
            self.end_stream(index);
        }
    }

    fn end_stream(&mut self, index: usize) {
        let Some(mut stream) = self.streams.take(index) else { return };
        stream.state = match stream.state {
            State::Running(ticket) => State::Ending(self.engine.cancel_stream(ticket)),
            State::Pausing(ticket) | State::Ending(ticket) => State::Ending(ticket),
            State::Paused => {
                let outcome = TerminalOutcome::Canceled(CancelEffect::NoEffect);
                return self.ended(index, &stream, outcome);
            }
        };
        self.streams.put(index, stream);
    }

    /// Try again to run the streams that found the engine full. Call it before each wait: only an
    /// end or a pause makes room, and both wake the host.
    pub(super) fn resume_streams(&mut self) {
        if !core::mem::take(&mut self.streams.starved) {
            return;
        }
        for index in 0..self.streams.slots.len() {
            if let Some(stream) = self.streams.take(index) {
                self.settle(index, stream);
            }
        }
    }

    /// Take what the streams have, up to a limit, so that they do not hold up all else.
    pub(super) fn take_streams(&mut self) {
        for _ in 0..QUEUED {
            if self.streams.count == 0 {
                return;
            }
            let Some((id, item, terminal)) = self.event() else { return };
            self.streamed(id, item, terminal);
        }
    }

    /// The next event of any stream. The bytes are copied, which gives the buffer back.
    fn event(&mut self) -> Option<(StreamId, Item, Option<TerminalOutcome>)> {
        let StreamEvent { id, item, terminal, .. } = self.engine.next_stream_event()?;
        let item = match item {
            StreamItem::Accept(socket) => Item::Socket(socket),
            StreamItem::Recv(buffer) => Item::Bytes(copy(buffer.as_slice())),
            StreamItem::Ended => Item::None,
        };
        Some((id, item, terminal))
    }

    fn streamed(&mut self, id: StreamId, item: Item, terminal: Option<TerminalOutcome>) {
        let Some(&index) = self.streams.running.get(id.cookie().slot_index()) else { return };
        let Some(mut stream) = self.streams.take(index) else { return };
        let some = !matches!(item, Item::None);
        if let Some((outcome, output)) = self.keep(&mut stream, item) {
            stream.credit = stream.credit.saturating_sub(1);
            let id = self.streams.id(index);
            let item = Finished { id, tag: stream.tag, outcome, output, more: true };
            let mut queue = self.shared.queue();
            queue.items = queue.items.saturating_add(1);
            queue.finished.push_back(item);
            drop(queue);
            self.shared.ready.notify_one();
        }
        if let Some(outcome) = terminal {
            let ending = matches!(stream.state, State::Ending(_));
            stream.state = State::Paused;
            let goes_on = stream.goes_on(outcome, some);
            if ending && goes_on {
                let canceled = TerminalOutcome::Canceled(CancelEffect::NoEffect);
                return self.ended(index, &stream, canceled);
            }
            if stream.cut.is_some() || !goes_on {
                return self.ended(index, &stream, outcome);
            }
        }
        self.settle(index, stream);
    }

    /// Run the stream if it has credit, and otherwise do not.
    fn settle(&mut self, index: usize, mut stream: Stream<'env>) {
        stream.state = match stream.state {
            State::Running(ticket) if stream.cut.is_some() => {
                State::Ending(self.engine.cancel_stream(ticket))
            }
            State::Running(ticket) if stream.credit == 0 => {
                State::Pausing(self.engine.cancel_stream(ticket))
            }
            State::Paused if stream.credit != 0 => match self.launch(stream.kind, stream.file) {
                Ok(ticket) => State::Running(ticket),
                Err(error) if error.kind() == ErrorKind::Busy => {
                    self.streams.starved = true;
                    State::Paused
                }
                Err(error) => {
                    let effect = FailureEffect::NoEffect;
                    let failed = TerminalOutcome::Failed { error, effect };
                    stream.state = State::Paused;
                    return self.ended(index, &stream, failed);
                }
            },
            state @ (State::Running(_) | State::Pausing(_) | State::Ending(_) | State::Paused) => {
                state
            }
        };
        self.streams.put(index, stream);
    }

    /// Report the end of a stream that was taken from its slot.
    fn ended(&mut self, index: usize, stream: &Stream<'env>, outcome: TerminalOutcome) {
        let id = self.streams.id(index);
        if let Some(slot) = self.streams.slots.get_mut(index) {
            slot.generation = slot.generation.checked_add(1).unwrap_or(1);
        }
        self.streams.count = self.streams.count.saturating_sub(1);
        self.unreserve(stream.place);
        let outcome = stream.cut.map_or(outcome, |Cut { error, lost }| TerminalOutcome::Failed {
            error,
            effect: if lost { FailureEffect::Uncertain } else { FailureEffect::NoEffect },
        });
        self.end(Finished { id, tag: stream.tag, outcome, output: Output::None, more: false });
    }

    /// What the caller gets of an item. What cannot be kept ends the stream.
    fn keep(&mut self, stream: &mut Stream<'_>, item: Item) -> Option<(TerminalOutcome, Output)> {
        if matches!(item, Item::None) {
            return None;
        }
        let refused = if let Some(cut) = stream.cut {
            Some(cut.error)
        } else if self.stopping {
            // Nobody may be there to take it.
            Some(Error::new(ErrorKind::Canceled))
        } else {
            self.shared.queue().make_room(1).err().map(|_| NO_MEMORY)
        };
        if let Some(error) = refused {
            // This drops the item, which closes a socket.
            stream.cut = Some(Cut { error, lost: true });
            return None;
        }
        match item {
            Item::None => None,
            Item::Bytes(Ok(bytes)) => {
                // A buffer of a stream has fewer than 2^32 bytes.
                let len = u32::try_from(bytes.as_slice().len()).unwrap_or(u32::MAX);
                Some((TerminalOutcome::Completed(len), Output::Item(bytes)))
            }
            Item::Bytes(Err(error)) => {
                stream.cut = Some(Cut { error, lost: true });
                None
            }
            Item::Socket(socket) => {
                let mut outcome = TerminalOutcome::Completed(0);
                let output = self.opened(stream.place.take(), Some(socket), &mut outcome);
                if let TerminalOutcome::Failed { error, .. } = outcome {
                    stream.cut = Some(Cut { error, lost: true });
                    return None;
                }
                match self.reserve() {
                    Ok(next) => stream.place = Some(next),
                    Err(error) => stream.cut = Some(Cut { error, lost: false }),
                }
                Some((outcome, output))
            }
        }
    }
}
