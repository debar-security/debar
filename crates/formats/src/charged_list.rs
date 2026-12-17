use crate::held_bytes::{BoundedMemory, GrowingRoom};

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
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            items: Vec::new(),
            room: memory.growing_room(),
        }
    }

    #[must_use]
    pub fn pushed(&mut self, item: T) -> bool {
        if self.items.len() == self.items.capacity() {
            let more = self.items.capacity().max(FIRST_CAPACITY);
            let bytes = u64::try_from(more)
                .unwrap_or(u64::MAX)
                .saturating_mul(u64::try_from(size_of::<T>()).unwrap_or(u64::MAX));
            if !self.room.grown_by(bytes) {
                return false;
            }
            self.items.reserve_exact(more);
        }
        self.items.push(item);
        true
    }

    pub fn pop(&mut self) -> Option<T> {
        self.items.pop()
    }

    pub fn last_mut(&mut self) -> Option<&mut T> {
        self.items.last_mut()
    }

    pub fn as_slice(&self) -> &[T] {
        &self.items
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn sort_by_key<K: Ord>(&mut self, key: impl FnMut(&T) -> K) {
        self.items.sort_by_key(key);
    }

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
