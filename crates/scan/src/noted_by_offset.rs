use std::collections::BTreeMap;

use debar_formats::{BoundedMemory, GrowingRoom};

use crate::peak_memory::widened;

const FEWEST_OF_A_NODES_PLACES_FILLED: u64 = 2;
const LINKS_BETWEEN_THE_NODES_FOR_AN_ENTRY_BYTES: u64 = 16;

pub(crate) struct NotedByOffset<T> {
    noted: BTreeMap<u64, T>,
    room: Option<GrowingRoom>,
}

impl<T> Default for NotedByOffset<T> {
    fn default() -> Self {
        Self {
            noted: BTreeMap::new(),
            room: None,
        }
    }
}

impl<T: PartialOrd> NotedByOffset<T> {
    const ENTRY_BYTES: u64 = widened(size_of::<(u64, T)>()) * FEWEST_OF_A_NODES_PLACES_FILLED
        + LINKS_BETWEEN_THE_NODES_FOR_AN_ENTRY_BYTES;

    pub(crate) fn note(&mut self, offset: u64, noted: T, memory: &BoundedMemory) -> bool {
        if let Some(noted_there) = self.noted.get_mut(&offset) {
            if *noted_there < noted {
                *noted_there = noted;
            }
            return true;
        }
        let room = self.room.get_or_insert_with(|| memory.growing_room());
        let has_room = room.grown_by(Self::ENTRY_BYTES);
        if has_room {
            self.noted.insert(offset, noted);
        }
        has_room
    }

    pub(crate) fn holds(&self, offset: u64) -> bool {
        self.noted.contains_key(&offset)
    }

    pub(crate) fn offsets(&self) -> impl Iterator<Item = u64> {
        self.noted.keys().copied()
    }

    pub(crate) fn last_noted_up_to(&self, offset: u64) -> Option<(u64, &T)> {
        self.noted
            .range(..=offset)
            .next_back()
            .map(|(noted_at, noted)| (*noted_at, noted))
    }
}
