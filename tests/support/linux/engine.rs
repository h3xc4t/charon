use super::*;

impl<'env, S: KernelSource> Engine<'env, S> {
    #[expect(clippy::missing_const_for_fn, reason = "matching a non-const enum with a destructor")]
    pub(crate) fn decline_on_uring(&mut self, kind: SyscallOpKind) {
        if let Primary::Uring(driver) = &mut self.primary {
            driver.declined = Some(kind);
        }
    }

    #[expect(clippy::missing_const_for_fn, reason = "matching a non-const enum with a destructor")]
    pub(crate) fn forget_fixed_files_on_uring(&mut self) {
        if let Primary::Uring(driver) = &mut self.primary {
            driver.forget_fixed_files();
        }
    }

    pub(crate) const fn handoff_buffers_available(&self) -> usize {
        self.handoff_pool.available()
    }

    pub(crate) const fn handoff_buffers_total(&self) -> usize {
        self.handoff_pool.total()
    }

    #[expect(clippy::missing_const_for_fn, reason = "matching a non-const enum with a destructor")]
    pub(crate) fn linked_chains(&self) -> Option<u64> {
        if let Primary::Uring(driver) = &self.primary { Some(driver.linked_chains) } else { None }
    }

    /// Fixed reads and writes io_uring has issued, if it is the primary.
    pub(super) const fn fixed_transfers(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary {
            Some(driver.fixed_transfers.get())
        } else {
            None
        }
    }

    /// Fixed vectored reads and writes (`READV_FIXED`/`WRITEV_FIXED`)
    /// io_uring has issued, if it is the primary.
    pub(super) const fn fixed_vectored_transfers(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary {
            Some(driver.fixed_vectored_transfers.get())
        } else {
            None
        }
    }

    /// Zero-copy send results io_uring held back for their release
    /// notification, if it is the primary.
    pub(super) const fn held_back(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary { Some(driver.held_back) } else { None }
    }

    /// Signal waits io_uring submitted again after `EAGAIN`, if it is the
    /// primary.
    pub(super) const fn retried(&self) -> Option<u32> {
        if let Primary::Uring(driver) = &self.primary { Some(driver.retried) } else { None }
    }

    /// How the primary holds a registered file.
    pub(super) fn attachment_of(&self, id: impl Into<ResourceId<'env>>) -> Option<Attachment> {
        let id = id.into();
        self.files.get(id.index, id.generation).map(|registered| registered.attachment)
    }
}
