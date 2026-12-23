use std::collections::{BTreeMap, BTreeSet};

use crate::held_bytes::{BoundedMemory, GrowingRoom};

const HELD_FOR_A_STRETCH_BYTES: u64 = 48;

pub struct StretchesRead {
    ends_by_start: BTreeMap<u64, u64>,
    parts_of_sectors: BTreeSet<(u64, u64)>,
    room: GrowingRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextToRead {
    Stretch { start: u64, end: u64 },
    Nothing,
    NoRoomToNoteIt,
}

impl StretchesRead {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            ends_by_start: BTreeMap::new(),
            parts_of_sectors: BTreeSet::new(),
            room: memory.growing_room(),
        }
    }

    pub fn hold_all_of(&self, from: u64, end: u64) -> bool {
        self.end_of_the_one_holding(from)
            .is_some_and(|held_up_to| held_up_to >= end)
    }

    pub fn end_of_the_one_holding(&self, at: u64) -> Option<u64> {
        self.ends_by_start
            .range(..=at)
            .next_back()
            .map(|(_, end)| *end)
            .filter(|end| *end > at)
    }

    pub fn next_part_of_a_sector(&mut self, from: u64, end: u64) -> NextToRead {
        if self.parts_of_sectors.contains(&(from, end)) {
            return NextToRead::Nothing;
        }
        if !self.there_is_room_for_one_more() {
            return NextToRead::NoRoomToNoteIt;
        }
        self.parts_of_sectors.insert((from, end));
        NextToRead::Stretch { start: from, end }
    }

    pub fn next_in(&mut self, from: u64, end: u64) -> NextToRead {
        let mut start = from;
        if let Some((_, before)) = self.ends_by_start.range(..=start).next_back() {
            start = start.max(*before);
        }
        if start >= end {
            return NextToRead::Nothing;
        }
        let stop = self
            .ends_by_start
            .range(start..)
            .next()
            .map_or(end, |(next, _)| end.min(*next));
        if self.noted(start, stop) {
            NextToRead::Stretch { start, end: stop }
        } else {
            NextToRead::NoRoomToNoteIt
        }
    }

    fn noted(&mut self, start: u64, end: u64) -> bool {
        let end = self.ends_by_start.remove(&end).unwrap_or(end);
        if let Some((_, before)) = self.ends_by_start.range_mut(..=start).next_back()
            && *before == start
        {
            *before = end;
            return true;
        }
        let room_is_there = self.there_is_room_for_one_more();
        if room_is_there {
            self.ends_by_start.insert(start, end);
        }
        room_is_there
    }

    fn there_is_room_for_one_more(&mut self) -> bool {
        let kept = self
            .ends_by_start
            .len()
            .saturating_add(self.parts_of_sectors.len());
        let needed = u64::try_from(kept)
            .unwrap_or(u64::MAX)
            .saturating_add(1)
            .saturating_mul(HELD_FOR_A_STRETCH_BYTES);
        needed <= self.room.charged()
            || self
                .room
                .grown_by(needed.saturating_sub(self.room.charged()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_whole(read: &mut StretchesRead, from: u64, end: u64) -> Vec<(u64, u64)> {
        let mut stretches = Vec::new();
        while let NextToRead::Stretch { start, end } = read.next_in(from, end) {
            stretches.push((start, end));
        }
        stretches
    }

    #[test]
    fn a_stretch_is_read_once_however_the_ones_asked_for_overlap() {
        let mut read = StretchesRead::within(&BoundedMemory::bounded_by(None));

        assert_eq!(read_whole(&mut read, 10, 20), [(10, 20)]);
        assert_eq!(read_whole(&mut read, 30, 40), [(30, 40)]);
        assert_eq!(read_whole(&mut read, 12, 18), []);
        assert_eq!(read_whole(&mut read, 5, 50), [(5, 10), (20, 30), (40, 50)]);
        assert_eq!(read.ends_by_start.len(), 1);
        assert_eq!(read_whole(&mut read, 0, 60), [(0, 5), (50, 60)]);
        assert_eq!(read_whole(&mut read, 0, 60), []);
    }

    #[test]
    fn a_stretch_there_is_no_room_to_note_is_not_taken_for_read() {
        let mut read = StretchesRead::within(&BoundedMemory::bounded_by(Some(50)));

        assert_eq!(read_whole(&mut read, 0, 10), [(0, 10)]);
        assert_eq!(read.next_in(20, 30), NextToRead::NoRoomToNoteIt);
        assert_eq!(read_whole(&mut read, 5, 15), [(10, 15)]);
    }
}
