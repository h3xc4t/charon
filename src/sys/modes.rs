//! Which sockets charon made non-blocking, and how many registrations
//! need them so, for the whole process.
//!
//! `O_NONBLOCK` belongs to the open file description, which duplicates
//! share, in one engine or in several. A readiness primary sets it on a
//! blocking socket at registration; the mode is restored only when the
//! last registration that needs it lets go. This is the bookkeeping
//! alone, with no system call, so it runs under Miri and Kani; the
//! [`ProcessControlBlock`](crate::process::ProcessControlBlock) holds it
//! behind a lock, under which the mode is read and changed.

use core::num::NonZeroU32;

/// A socket's identity, which duplicates share and no other open socket
/// has: the device and inode `fstat` reports (Linux, DragonFly), or on
/// FreeBSD, whose `fstat` reports 0 for both, the address of its protocol
/// control block, and on macOS, whose internet sockets also report 0 for
/// both, the socket's handle from `proc_pidfdinfo` (`unix::socket_key`).
/// Uniqueness is tested natively on Linux, macOS, FreeBSD, NetBSD, OpenBSD and DragonFly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SocketKey {
    pub(crate) device: u64,
    pub(crate) inode: u64,
}

/// The table under the lock it is read and changed with, together with
/// the modes it records. Every access writes, so a plain mutex.
#[cfg(any(target_os = "linux", kqueue, event_ports))]
pub(crate) type Lock = std::sync::Mutex<Shared>;

/// What [`Shared::leave`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Leave {
    /// It was the last registration: restore the mode.
    Last,
    /// Others remain: leave the mode.
    Others,
    /// The socket is not listed: nothing to do.
    Absent,
}

/// The sockets charon set non-blocking, each with the number of
/// registrations that need it so. A socket is listed exactly while
/// charon's change to it stands.
#[derive(Debug, Default)]
pub(crate) struct Shared {
    /// Grows at registration, to the number of sockets registered on
    /// readiness primaries at once, which only the caller knows; not per
    /// operation (AGENTS.md §8). Keys are distinct.
    entries: Vec<(SocketKey, NonZeroU32)>,
}

impl Shared {
    /// No socket listed.
    pub(crate) const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Counts one more registration of `key`, listing it if it is not.
    ///
    /// # Errors
    ///
    /// `None`, with nothing changed, if the count would overflow.
    pub(crate) fn join(&mut self, key: SocketKey) -> Option<()> {
        match self.entries.iter_mut().find(|(listed, _)| *listed == key) {
            Some((_, count)) => *count = count.checked_add(1)?,
            None => self.entries.push((key, NonZeroU32::MIN)),
        }
        Some(())
    }

    /// Adds two optional claims, leaving both counts unchanged on overflow.
    #[cfg(any(target_os = "linux", kqueue, event_ports, test, kani))]
    pub(crate) fn join_pair(&mut self, keys: [Option<SocketKey>; 2]) -> Option<()> {
        let counts = keys.map(|key| key.map(|key| self.count(key)));
        let same_key = matches!(keys, [Some(first), Some(second)] if first == second);
        claims_fit(counts, same_key).then_some(())?;
        // The caller holds the mode lock, so neither count can change
        // between preflight and the two increments.
        for key in keys.into_iter().flatten() {
            self.join(key)?;
        }
        Some(())
    }

    /// Whether `key` is listed.
    pub(crate) fn listed(&self, key: SocketKey) -> bool {
        self.entries.iter().any(|(listed, _)| *listed == key)
    }

    /// Counts one registration of `key` fewer, and unlists it at zero.
    pub(crate) fn leave(&mut self, key: SocketKey) -> Leave {
        let Some(position) = self.entries.iter().position(|(listed, _)| *listed == key) else {
            return Leave::Absent;
        };
        let Some((_, count)) = self.entries.get_mut(position) else { return Leave::Absent };
        if let Some(fewer) = NonZeroU32::new(count.get().wrapping_sub(1)) {
            *count = fewer;
            return Leave::Others;
        }
        self.entries.swap_remove(position);
        Leave::Last
    }

    /// The number of registrations counted for `key`.
    #[cfg(any(target_os = "linux", kqueue, event_ports, test, kani))]
    fn count(&self, key: SocketKey) -> u32 {
        self.entries
            .iter()
            .find(|(listed, _)| *listed == key)
            .map_or_default(|(_, count)| count.get())
    }
}

/// Whether both claims fit the current counts. When both name one key,
/// both counts were read from the same entry.
#[cfg(any(target_os = "linux", kqueue, event_ports, test, kani))]
fn claims_fit([first, second]: [Option<u32>; 2], same_key: bool) -> bool {
    match (first, second) {
        (Some(count), Some(_)) if same_key => count.checked_add(2).is_some(),
        _ => first != Some(u32::MAX) && second != Some(u32::MAX),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/sys/modes.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/sys/modes.rs"]
mod proofs;
