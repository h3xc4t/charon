use super::*;

impl<S: KernelSource> Engine<'_, S> {
    pub(crate) fn stream_pool_available(&self) -> Option<u16> {
        self.stream_pool.as_ref().map(StreamBufPool::available_count)
    }
}
