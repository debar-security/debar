#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::cell::Cell;

use crate::pdf::searchable::Searchable;

pub struct CountedBytes<'t> {
    text: &'t [u8],
    bytes: Cell<u64>,
}

impl<'t> CountedBytes<'t> {
    pub fn of(text: &'t [u8]) -> Self {
        Self {
            text,
            bytes: Cell::new(0),
        }
    }

    pub fn read(&self) -> u64 {
        self.bytes.get()
    }

    fn count(&self, bytes: u64) {
        self.bytes.set(self.bytes.get() + bytes);
    }

    fn count_searched(&self, from: u64, end: u64, found: Option<u64>) {
        self.count(found.unwrap_or(end).saturating_sub(from));
    }
}

impl Searchable for CountedBytes<'_> {
    fn length(&self) -> u64 {
        self.text.length()
    }

    fn byte(&self, at: u64) -> Option<u8> {
        self.count(1);
        self.text.byte(at)
    }

    fn find(&self, needle: &[u8], from: u64, end: u64) -> Option<u64> {
        let found = self.text.find(needle, from, end);
        self.count_searched(from, end, found);
        found
    }

    fn find_byte(&self, byte: u8, from: u64, end: u64) -> Option<u64> {
        let found = self.text.find_byte(byte, from, end);
        self.count_searched(from, end, found);
        found
    }

    fn copy(&self, from: u64, length: u64, into: &mut Vec<u8>) {
        self.count(length);
        self.text.copy(from, length, into);
    }

    fn count_an_object_read(&self) {}

    fn count_bytes_examined(&self, _bytes: u64) {}
}

pub fn drawing(mut state: u64) -> impl FnMut(usize) -> usize {
    move |below| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(state >> 33).unwrap() % below
    }
}

pub fn drawn_runs(
    pieces: &[&[u8]],
    drawn: &mut impl FnMut(usize) -> usize,
) -> Vec<(Vec<u8>, usize)> {
    const TIMES: usize = 400;
    const TIMES_OF_A_FILLER: usize = 12 * TIMES;
    (0..=drawn(3))
        .map(|_| {
            if drawn(4) == 0 {
                let filler = pieces.get(drawn(pieces.len())).copied().unwrap();
                return (filler.to_vec(), TIMES_OF_A_FILLER);
            }
            let unit = (0..=drawn(7))
                .flat_map(|_| pieces.get(drawn(pieces.len())).copied().unwrap())
                .copied()
                .collect();
            (unit, if drawn(4) == 0 { 1 } else { TIMES })
        })
        .collect()
}

pub fn text_of(runs: &[(Vec<u8>, usize)]) -> Vec<u8> {
    runs.iter()
        .flat_map(|(unit, times)| unit.repeat(*times))
        .collect()
}
