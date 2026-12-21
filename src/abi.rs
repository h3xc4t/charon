//! Checked reads of initialized, fixed-size native records.
use alloc::borrow::Cow;
use zerocopy::FromBytes;

/// Borrow an aligned prefix or copy a misaligned one. The caller validates fields.
pub(crate) fn prefix<T: bytemuck::Pod + FromBytes>(bytes: &[u8]) -> Option<Cow<'_, T>> {
    let head = bytes.get(..size_of::<T>())?;
    match bytemuck::try_from_bytes(head) {
        Ok(raw) => Some(Cow::Borrowed(raw)),
        Err(bytemuck::PodCastError::TargetAlignmentGreaterAndInputNotAligned) => {
            T::read_from_bytes(head).ok().map(Cow::Owned)
        }
        Err(_) => None,
    }
}
