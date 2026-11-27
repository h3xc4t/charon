use super::*;

impl StreamBufPool {
    /// Copies `bytes` into an already-staged buffer and commits it as a
    /// [`LeasedBuf`] for safe unit tests outside `unsafe`-enabled modules.
    pub(crate) fn commit_test_bytes(
        &self,
        buf_id: u16,
        bytes: &[u8],
    ) -> Result<LeasedBuf<'_>, Error> {
        (bytes.len() <= self.slab.buf_size()).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let ptr = self.slab.buf_ptr(buf_id).ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
        // SAFETY: `buf_id` is staged and exclusively held for this test write.
        unsafe { ptr.as_ptr().copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        // SAFETY: write completed above; no kernel/worker touches `buf_id`.
        unsafe { self.commit_staged(buf_id, bytes.len()) }
    }
}
