use super::*;

impl<S: KernelSource> Engine<'_, S> {
    /// The backend running an operation, while it is in flight.
    pub(super) fn backend_of(&self, cookie: CompletionCookie) -> Option<Backend> {
        self.slots.get(cookie.slot().value(), cookie.generation()).and_then(|flight| flight.backend)
    }
}
