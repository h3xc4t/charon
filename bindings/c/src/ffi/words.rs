//! Words of memory that threads and engines wait on.

use core::ptr;
use core::sync::atomic::Ordering;

use charon::process::FutexWord;

use super::{charon_engine, charon_error, guarded, invalid, submit};
use crate::fallible;
use crate::host::{HostError, Operation};

/// A number of 32 bits that operations wait on. It belongs to no engine: any thread may use it, and
/// the operations of several engines may wait on it.
#[allow(non_camel_case_types)]
#[derive(Debug)]
pub struct charon_word(FutexWord);

/// # Safety
///
/// `word` is null, or a word that no thread frees during `'w`.
unsafe fn shared<'w>(word: *const charon_word) -> Result<&'w FutexWord, HostError> {
    // SAFETY: as the caller promises.
    unsafe { word.as_ref() }.map(|word| &word.0).ok_or_else(invalid)
}

/// Create a word with this value and write it to `*word`. Give it back with charon_word_free().
///
/// # Safety
///
/// `word` is null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_word_new(value: u32, word: *mut *mut charon_word) -> charon_error {
    guarded(|| {
        if word.is_null() {
            return Err(invalid());
        }
        let room = fallible::room()?;
        let made = Box::into_raw(Box::write(room, charon_word(FutexWord::new(value))));
        // SAFETY: not null, and writable as the caller promises.
        unsafe { word.write(made) };
        Ok(())
    })
}

/// Release a word and set `*word` to null. Operations that wait on it keep its memory, but nobody
/// can wake them any more. Null changes nothing.
///
/// # Safety
///
/// `word` is null, or points to null or to a word that no other thread uses.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn charon_word_free(word: *mut *mut charon_word) {
    let freed = guarded(|| {
        // SAFETY: null, or valid for reads and writes as the caller promises.
        let Some(place) = (unsafe { word.as_mut() }) else { return Ok(()) };
        let word = core::mem::replace(place, ptr::null_mut());
        if !word.is_null() {
            // SAFETY: `charon_word_new` made it, and it was in use here only.
            drop(unsafe { Box::from_raw(word) });
        }
        Ok(())
    });
    debug_assert_eq!(freed, super::SUCCESS);
}

/// Write the value of the word to `*value`. The caller sees all that another thread did before it
/// stored that value.
///
/// # Safety
///
/// `word` is null, or a word that no thread frees during the call. `value` is null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_word_load(
    word: *const charon_word,
    value: *mut u32,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let word = unsafe { shared(word) }?;
        if value.is_null() {
            return Err(invalid());
        }
        // SAFETY: not null, and writable as the caller promises.
        unsafe { value.write(word.load(Ordering::Acquire)) };
        Ok(())
    })
}

/// Change the value of the word. This wakes nobody: call charon_word_wake() after it.
///
/// # Safety
///
/// `word` is null, or a word that no thread frees during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_word_store(word: *const charon_word, value: u32) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        unsafe { shared(word) }?.store(value, Ordering::Release);
        Ok(())
    })
}

/// Add to the word in one step, and write what it was before to `*before`, which may be null. It
/// starts again at 0 after the largest number, and wakes nobody.
///
/// # Safety
///
/// `word` is null, or a word that no thread frees during the call. `before` is null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_word_add(
    word: *const charon_word,
    number: u32,
    before: *mut u32,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let was = unsafe { shared(word) }?.fetch_add(number, Ordering::AcqRel);
        if !before.is_null() {
            // SAFETY: not null, and writable as the caller promises.
            unsafe { before.write(was) };
        }
        Ok(())
    })
}

/// Start to wait until charon_word_wake() wakes the operation. It fails with
/// CHARON_ERROR_WOULD_BLOCK if the word is not `expected`, so a change just before the wait is not
/// missed. Load the word again afterwards.
///
/// Without io_uring this needs CHARON_QUIRK_POOL_MAY_WAIT. Then each wait occupies a worker, a
/// cancellation cannot end it once it runs, and charon_engine_free() waits until somebody wakes it.
///
/// # Safety
///
/// As for charon_read(). `word` is null, or a word that no thread frees during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_word_wait(
    engine: *const charon_engine,
    word: *const charon_word,
    expected: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let word = unsafe { shared(word) }?.clone();
        Ok(Operation::WaitWord { word, expected })
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wake up to `most` operations that wait on the word, those that waited longest first. The
/// completion's `value` is how many it woke.
///
/// # Safety
///
/// As for charon_read(). `word` is null, or a word that no thread frees during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_word_wake(
    engine: *const charon_engine,
    word: *const charon_word,
    most: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: as the caller promises.
        let word = unsafe { shared(word) }?.clone();
        Ok(Operation::WakeWord { word, most })
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}
