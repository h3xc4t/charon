use super::*;

impl<A: Access> Reservation<A> {
    /// The granule table, for tests that change granules directly (none
    /// runs under Miri).
    pub(crate) const fn core(&self) -> &Granules {
        &self.core
    }
}
