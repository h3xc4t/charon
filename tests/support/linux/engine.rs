use super::*;

impl<'env, S: KernelSource> Engine<'env, S> {
    pub(crate) fn decline_on_uring(&mut self, kind: SyscallOpKind) {
        if let Primary::Uring(driver) = self.drivers.primary_mut() {
            driver.declined = driver.declined.union(crate::coverage::KindSet::of(&[kind]));
        }
    }

    pub(crate) fn forget_setup_opcodes_on_uring(&mut self) {
        if let Primary::Uring(driver) = self.drivers.primary_mut() {
            driver.forget_setup_opcodes();
        }
    }

    /// Whether the ring is the primary and its kernel has the opcode of `kind`.
    pub(crate) fn uring_runs(&self, kind: SyscallOpKind) -> bool {
        matches!(self.drivers.primary(), Primary::Uring(driver) if driver.supports(kind))
    }

    /// The descriptors the kernel stored for the `Pipe` in flight as `cookie`.
    pub(crate) fn uring_pipe_fds(
        &self,
        cookie: CompletionCookie,
    ) -> Option<[std::os::fd::RawFd; 2]> {
        if let Primary::Uring(driver) = self.drivers.primary() {
            driver.pipe_fds_of(cookie)
        } else {
            None
        }
    }

    pub(crate) fn decline_on_linux_primary(&mut self, kind: SyscallOpKind) {
        let mask = crate::coverage::KindSet::of(&[kind]);
        match self.drivers.primary_mut() {
            Primary::Uring(driver) => driver.declined = driver.declined.union(mask),
            Primary::Epoll(driver) => driver.declined = driver.declined.union(mask),
            Primary::Poll(_) | Primary::None | Primary::_Phantom(_, _) => {}
        }
        if let Some(crate::sys::secondary::DriverEntry::Epoll(driver)) =
            self.drivers.secondary_mut(Backend::LinuxEpoll)
        {
            driver.declined = driver.declined.union(mask);
        }
    }

    pub(crate) fn forget_fixed_files_on_uring(&mut self) {
        if let Primary::Uring(driver) = self.drivers.primary_mut() {
            driver.forget_fixed_files();
        }
    }

    pub(crate) const fn handoff_buffers_available(&self) -> usize {
        self.handoff_pool.available()
    }

    pub(crate) const fn handoff_buffers_total(&self) -> usize {
        self.handoff_pool.total()
    }

    pub(crate) fn linked_chains(&self) -> Option<u64> {
        if let Primary::Uring(driver) = self.drivers.primary() {
            Some(driver.linked_chains)
        } else {
            None
        }
    }

    /// Fixed reads and writes io_uring has issued, if it is the primary.
    pub(super) fn fixed_transfers(&self) -> Option<u32> {
        if let Primary::Uring(driver) = self.drivers.primary() {
            Some(driver.fixed_transfers.get())
        } else {
            None
        }
    }

    /// Fixed vectored reads and writes (`READV_FIXED`/`WRITEV_FIXED`)
    /// io_uring has issued, if it is the primary.
    pub(super) fn fixed_vectored_transfers(&self) -> Option<u32> {
        if let Primary::Uring(driver) = self.drivers.primary() {
            Some(driver.fixed_vectored_transfers.get())
        } else {
            None
        }
    }

    /// Zero-copy send results io_uring held back for their release
    /// notification, if it is the primary.
    pub(super) fn held_back(&self) -> Option<u32> {
        if let Primary::Uring(driver) = self.drivers.primary() {
            Some(driver.held_back)
        } else {
            None
        }
    }

    /// Signal waits io_uring submitted again after `EAGAIN`, if it is the
    /// primary.
    pub(super) fn retried(&self) -> Option<u32> {
        if let Primary::Uring(driver) = self.drivers.primary() {
            Some(driver.retried)
        } else {
            None
        }
    }

    /// How the primary holds a registered file.
    pub(super) fn attachment_of(&self, id: impl Into<ResourceId<'env>>) -> Option<Attachment> {
        let id = id.into();
        self.files.get(id.index, id.generation).map(|registered| registered.attachment)
    }
}
