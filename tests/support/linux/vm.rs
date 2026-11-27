use super::*;

impl<A: Access> Reservation<A> {
    /// A reservation at `address`, where nothing else is mapped, for tests
    /// that look at the address space after it is dropped: no other
    /// test's mapping lands at a fixed low address.
    pub(crate) fn at(order: GranuleOrder, count: u32, address: NonNull<u8>) -> Result<Self, Error> {
        Self::reserve_with(order, count, |len| {
            let range = sys::RawRange { ptr: address, len, tag: sys::Tag::of(address) };
            // SAFETY: `MAP_FIXED_NOREPLACE` replaces nothing, so no memory
            // anything refers to changes.
            match unsafe { sys::os::reserve_again(range) } {
                sys::os::Left::Reserved => Ok(address),
                sys::os::Left::Unknown => Err(Error::new(ErrorKind::AlreadyExists)),
            }
        })
    }
}
