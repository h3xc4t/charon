use super::*;

impl Driver<'_> {
    pub(crate) fn fixed_vectored_opcodes(&self) -> [bool; 2] {
        [OP_READV_FIXED, OP_WRITEV_FIXED]
            .map(|opcode| self.opcodes.get(usize::from(opcode)).copied().unwrap_or(false))
    }

    /// Clears the probe's answer for `IORING_OP_BIND`, `IORING_OP_LISTEN`
    /// and `IORING_OP_PIPE`, as on a kernel older than they are.
    pub(crate) fn forget_setup_opcodes(&mut self) {
        for number in [56, 57, usize::from(OP_PIPE)] {
            if let Some(present) = self.opcodes.get_mut(number) {
                *present = false;
            }
        }
    }

    pub(crate) fn pipe_fds_of(&self, cookie: CompletionCookie) -> Option<[RawFd; 2]> {
        self.pipes.get(cookie)?;
        let cell = self.pipe_fds.get(usize_from(cookie.slot().value()))?;
        // SAFETY: the kernel writes the pair before `io_uring_enter` returns
        // (`io_pipe` never waits), so nothing writes it now.
        Some(unsafe { cell.get().read() })
    }

    /// Registers later files by descriptor number, as on a kernel without
    /// a sparse table.
    pub(crate) const fn forget_fixed_files(&mut self) {
        self.fixed_files = None;
    }
}
