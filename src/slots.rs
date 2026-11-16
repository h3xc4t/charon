//! Generation-checked slot table.
//!
//! The engine parks every in-flight operation here. A slot's generation is
//! bumped each time it is vacated, so the cookie of a finished operation
//! cannot reach whatever reuses its slot. Generations are 16 bits wide and
//! wrap; a stale cookie could match again only after 65 536 reuses of the
//! same slot.

#[derive(Debug)]
struct Entry<T> {
    generation: u16,
    value: Option<T>,
}

#[derive(Debug)]
pub(crate) struct Slots<T> {
    entries: Vec<Entry<T>>,
    free: Vec<u32>,
    limit: u32,
}

impl<T> Slots<T> {
    /// A table that holds at most `limit + 1` values (indices `0..=limit`).
    pub(crate) const fn with_max_index(limit: u32) -> Self {
        Self {
            entries: Vec::new(),
            free: Vec::new(),
            limit,
        }
    }

    /// Maximum number of values the table can hold.
    pub(crate) const fn capacity(&self) -> usize {
        self.limit as usize + 1
    }

    pub(crate) fn get(&self, index: u32, generation: u16) -> Option<&T> {
        self.entries
            .get(index as usize)
            .filter(|entry| entry.generation == generation)
            .and_then(|entry| entry.value.as_ref())
    }

    pub(crate) fn get_mut(&mut self, index: u32, generation: u16) -> Option<&mut T> {
        self.entry(index, generation)
            .and_then(|entry| entry.value.as_mut())
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len() - self.free.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Stores `value`, or gives it back if the table is full.
    pub(crate) fn insert(&mut self, value: T) -> Result<(u32, u16), T> {
        if let Some(index) = self.free.pop() {
            let entry = &mut self.entries[index as usize];
            entry.value = Some(value);
            return Ok((index, entry.generation));
        }
        match u32::try_from(self.entries.len()) {
            Ok(index) if index <= self.limit => {
                self.entries.push(Entry {
                    generation: 0,
                    value: Some(value),
                });
                Ok((index, 0))
            }
            _ => Err(value),
        }
    }

    fn entry(&mut self, index: u32, generation: u16) -> Option<&mut Entry<T>> {
        self.entries
            .get_mut(index as usize)
            .filter(|entry| entry.generation == generation && entry.value.is_some())
    }

    pub(crate) fn remove(&mut self, index: u32, generation: u16) -> Option<T> {
        let entry = self.entry(index, generation)?;
        entry.generation = entry.generation.wrapping_add(1);
        let value = entry.value.take();
        self.free.push(index);
        value
    }

    /// Replaces the value at `index` with `f(value)`. Returns whether the
    /// slot was live.
    ///
    /// If `f` panics the value is dropped, so `f` must not panic while the
    /// value guards memory the kernel is using.
    pub(crate) fn update(&mut self, index: u32, generation: u16, f: impl FnOnce(T) -> T) -> bool {
        let Some(entry) = self.entry(index, generation) else {
            return false;
        };
        entry.value = entry.value.take().map(f);
        true
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u32, u16, &T)> {
        (0_u32..).zip(&self.entries).filter_map(|(index, entry)| {
            entry
                .value
                .as_ref()
                .map(|value| (index, entry.generation, value))
        })
    }

    /// Leaks every stored value without running its destructor.
    pub(crate) fn leak(&mut self) {
        for entry in &mut self.entries {
            core::mem::forget(entry.value.take());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_keys_miss() {
        let mut slots = Slots::with_max_index(8);
        let (index, generation) = slots.insert("a").unwrap();
        assert_eq!(slots.remove(index, generation), Some("a"));
        assert_eq!(slots.remove(index, generation), None);

        let (reused, next) = slots.insert("b").unwrap();
        assert_eq!(reused, index);
        assert_ne!(next, generation);
        assert!(!slots.update(index, generation, |v| v));
        assert!(slots.update(reused, next, |_| "c"));
        assert_eq!(slots.iter().collect::<Vec<_>>(), [(reused, next, &"c")]);
        assert_eq!(slots.len(), 1);
    }

    #[test]
    fn full_table_returns_the_value() {
        let mut slots = Slots::with_max_index(0);
        slots.insert(1).unwrap();
        assert_eq!(slots.insert(2), Err(2));
    }

    #[test]
    fn leak_skips_destructors() {
        let marker = std::rc::Rc::new(());
        let mut slots = Slots::with_max_index(8);
        slots.insert(marker.clone()).unwrap();
        slots.leak();
        assert!(slots.is_empty() || slots.iter().next().is_none());
        drop(slots);
        assert_eq!(std::rc::Rc::strong_count(&marker), 2);
        // Balance the deliberate leak so Miri's leak checker stays quiet.
        // SAFETY: the leaked clone is never used again.
        unsafe { std::rc::Rc::decrement_strong_count(std::rc::Rc::as_ptr(&marker)) };
    }
}
