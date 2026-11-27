use super::*;

impl Driver<'_> {
    pub(crate) fn fixed_vectored_opcodes(&self) -> [bool; 2] {
        [OP_READV_FIXED, OP_WRITEV_FIXED]
            .map(|opcode| self.opcodes.get(usize::from(opcode)).copied().unwrap_or(false))
    }

    /// Registers later files by descriptor number, as on a kernel without
    /// a sparse table.
    pub(crate) const fn forget_fixed_files(&mut self) {
        self.fixed_files = None;
    }
}
