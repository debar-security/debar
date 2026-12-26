use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::in_place_sort::sort_stably_in_place;

const FIRST_CAPACITY: usize = 4;

pub struct ChargedList<T> {
    items: Vec<T>,
    room: GrowingRoom,
}

pub struct ChargedItems<T> {
    items: std::vec::IntoIter<T>,
    _room: GrowingRoom,
}

impl<T> ChargedList<T> {
    #[must_use]
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            items: Vec::new(),
            room: memory.growing_room(),
        }
    }

    #[must_use]
    pub const fn memory(&self) -> &BoundedMemory {
        self.room.memory()
    }

    #[must_use]
    pub fn pushed(&mut self, item: T) -> bool {
        if !self.room_for_one_more() {
            return false;
        }
        self.items.push(item);
        true
    }

    #[must_use]
    pub fn room_for_one_more(&mut self) -> bool {
        if self.items.len() < self.items.capacity() {
            return true;
        }
        self.grown()
    }

    #[must_use]
    pub fn grown(&mut self) -> bool {
        let more = self.items.capacity().max(FIRST_CAPACITY);
        if !self.room.grown_by(Self::bytes_of(more)) {
            return false;
        }
        let free = self.items.capacity().saturating_sub(self.items.len());
        self.items.reserve_exact(more.saturating_add(free));
        true
    }

    #[must_use]
    pub fn holds_beside_its_items(&mut self, bytes: u64) -> bool {
        self.room.grown_by(bytes)
    }

    pub fn give_back_what_most_items_left(&mut self) {
        let capacity = self.items.capacity();
        if self.items.is_empty() {
            self.items.shrink_to_fit();
        } else if capacity > FIRST_CAPACITY && self.items.len() <= capacity / 4 {
            self.items.shrink_to(capacity / 2);
        }
        let given_back = Self::bytes_of(capacity.saturating_sub(self.items.capacity()));
        self.room
            .shrunk_to(self.room.charged().saturating_sub(given_back));
    }

    fn bytes_of(items: usize) -> u64 {
        u64::try_from(items.saturating_mul(size_of::<T>())).unwrap_or(u64::MAX)
    }

    pub fn pop(&mut self) -> Option<T> {
        self.items.pop()
    }

    pub fn last_mut(&mut self) -> Option<&mut T> {
        self.items.last_mut()
    }

    pub fn get_mut(&mut self, at: usize) -> Option<&mut T> {
        self.items.get_mut(at)
    }

    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.items
    }

    pub fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.items
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.items.capacity()
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        self.items.len() == self.items.capacity()
    }

    pub fn for_each_mut(&mut self, each: impl FnMut(&mut T)) {
        self.items.iter_mut().for_each(each);
    }

    pub fn join_neighbours(&mut self, mut joined: impl FnMut(&mut T, &T) -> bool) {
        self.items.dedup_by(|next, before| joined(before, next));
    }

    pub fn retain(&mut self, is_kept: impl FnMut(&T) -> bool) {
        self.items.retain(is_kept);
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn remove_range(&mut self, start: usize, end: usize) {
        if start < end && end <= self.items.len() {
            self.items.drain(start..end);
        }
    }

    pub fn sort_unstable(&mut self)
    where
        T: Ord,
    {
        self.items.sort_unstable();
    }

    pub fn sort_by_key<K: Ord>(&mut self, key: impl Fn(&T) -> K) {
        sort_stably_in_place(&mut self.items, &key);
    }

    pub fn sort_from_by_key<K: Ord>(&mut self, start: usize, key: impl Fn(&T) -> K) {
        if let Some(items) = self.items.get_mut(start..) {
            sort_stably_in_place(items, &key);
        }
    }

    pub fn reverse_from(&mut self, start: usize) {
        if let Some(items) = self.items.get_mut(start..) {
            items.reverse();
        }
    }

    #[must_use]
    pub fn into_items(self) -> ChargedItems<T> {
        ChargedItems {
            items: self.items.into_iter(),
            _room: self.room,
        }
    }
}

impl<T> Iterator for ChargedItems<T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        self.items.next()
    }
}
