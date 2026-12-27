use std::ops::Range;

use memchr::arch::all::twoway;
use memchr::{memchr, memmem};

use super::work_of_a_run::{ByteWork, WorkOfARun};
use super::{RunStop, malformed};

const STARTS_LOOKED_AT_TOGETHER: usize = 4_096;
const BYTES_THE_RAREST_IS_CHOSEN_FROM: usize = 32;
const BYTES_SEARCHED_THAT_PAY_FOR_EXAMINING_ONE: usize = 32;
const BYTES_SEARCHED_THAT_PAY_FOR_PREPARING: u64 = 4_096;
const BYTES_THAT_PAY_FOR_A_MISS_OF_A_BYTE: usize = 256;
const BYTES_THAT_PAY_FOR_A_MISS_OF_A_PAIR: usize = 512;
const MISS_WORK: u64 = 2;
const SEARCH_PREPARED_WORK: u64 = 1;
const PAIR_PREPARED_WORK: u64 = 3;

pub struct NeedleSearch<'n> {
    needle: &'n [u8],
    rarest: u8,
    rarest_at: usize,
    by_pair: Option<PairFinder<'n>>,
    read_through: Option<twoway::Finder>,
}

struct PairFinder<'n> {
    at: usize,
    finder: memmem::Finder<'n>,
}

enum Looked {
    Found(usize),
    Nowhere,
    TooManyMissesBefore(usize),
}

impl<'n> NeedleSearch<'n> {
    pub fn prepared_for(
        needle: &'n [u8],
        searched: u64,
        work: &mut WorkOfARun<'_>,
    ) -> Result<Self, RunStop> {
        if searched < BYTES_SEARCHED_THAT_PAY_FOR_PREPARING {
            work.charge(SEARCH_PREPARED_WORK)?;
        }
        let (rarest_at, rarest) = rarest_byte(needle, searched);
        Ok(Self {
            needle,
            rarest,
            rarest_at,
            by_pair: None,
            read_through: None,
        })
    }

    pub fn first_in(
        &mut self,
        haystack: &[u8],
        work: &mut WorkOfARun<'_>,
    ) -> Result<Option<usize>, RunStop> {
        if self.needle.len() == 1 {
            return Ok(memchr(self.rarest, haystack));
        }
        let beside_a_start = self.needle.len().saturating_sub(1);
        let starts = haystack.len().saturating_sub(beside_a_start);
        let together = STARTS_LOOKED_AT_TOGETHER.max(self.needle.len());
        let mut from = 0usize;
        while from < starts {
            let looked_at = starts.saturating_sub(from).min(together);
            let end = from
                .saturating_add(looked_at)
                .saturating_add(beside_a_start);
            let piece = haystack.get(from..end).ok_or_else(malformed)?;
            if let Some(found) = self.first_in_a_piece(piece, work)? {
                return Ok(Some(from.saturating_add(found)));
            }
            from = from.saturating_add(looked_at);
        }
        Ok(None)
    }

    fn first_in_a_piece(
        &mut self,
        piece: &[u8],
        work: &mut WorkOfARun<'_>,
    ) -> Result<Option<usize>, RunStop> {
        let from = match self.looked_for_by_its_rarest_byte(piece, work)? {
            Looked::Found(at) => return Ok(Some(at)),
            Looked::Nowhere => return Ok(None),
            Looked::TooManyMissesBefore(from) => from,
        };
        let from = match self.looked_for_by_its_rarest_pair(piece, from, work)? {
            Looked::Found(at) => return Ok(Some(at)),
            Looked::Nowhere => return Ok(None),
            Looked::TooManyMissesBefore(from) => from,
        };
        let rest = piece.get(from..).ok_or_else(malformed)?;
        let found = self.found_reading_through(rest, work)?;
        Ok(found.map(|at| from.saturating_add(at)))
    }

    fn looked_for_by_its_rarest_byte(
        &self,
        piece: &[u8],
        work: &mut WorkOfARun<'_>,
    ) -> Result<Looked, RunStop> {
        let mut misses_paid_for = paid_for_by(piece, BYTES_THAT_PAY_FOR_A_MISS_OF_A_BYTE);
        let mut from = 0usize;
        while let Some(found) = self
            .places_of(
                self.rarest_at..self.rarest_at.saturating_add(1),
                piece,
                from,
            )
            .and_then(|searched| memchr(self.rarest, searched))
        {
            let candidate = from.saturating_add(found);
            if self.stands_at(candidate, piece, work)? {
                return Ok(Looked::Found(candidate));
            }
            from = candidate.saturating_add(1);
            match misses_paid_for.checked_sub(1) {
                Some(left) => misses_paid_for = left,
                None => return Ok(Looked::TooManyMissesBefore(from)),
            }
        }
        Ok(Looked::Nowhere)
    }

    fn looked_for_by_its_rarest_pair(
        &mut self,
        piece: &[u8],
        mut from: usize,
        work: &mut WorkOfARun<'_>,
    ) -> Result<Looked, RunStop> {
        if self.by_pair.is_none() {
            work.charge(PAIR_PREPARED_WORK)?;
            self.by_pair = Some(self.pair_with_its_rarest_byte());
        }
        let pair = self.by_pair.as_ref().ok_or_else(malformed)?;
        let mut misses_paid_for = paid_for_by(piece, BYTES_THAT_PAY_FOR_A_MISS_OF_A_PAIR);
        let comparing_one = self.comparing_work();
        let mut spent_on_misses = 0u64;
        while let Some(found) = self
            .places_of(pair.at..pair.at.saturating_add(2), piece, from)
            .and_then(|searched| pair.finder.find(searched))
        {
            let candidate = from.saturating_add(found);
            if self.stands_at(candidate, piece, work)? {
                return Ok(Looked::Found(candidate));
            }
            from = candidate.saturating_add(1);
            spent_on_misses = spent_on_misses.saturating_add(comparing_one);
            if let Some(left) = misses_paid_for.checked_sub(1) {
                misses_paid_for = left;
                continue;
            }
            work.charge(MISS_WORK)?;
            spent_on_misses = spent_on_misses.saturating_add(MISS_WORK);
            let left_to_look_at = bytes_counted(piece.len().saturating_sub(from));
            if spent_on_misses >= ByteWork::ReadingThrough.units_for(left_to_look_at) {
                return Ok(Looked::TooManyMissesBefore(from));
            }
        }
        Ok(Looked::Nowhere)
    }

    fn found_reading_through(
        &mut self,
        rest: &[u8],
        work: &mut WorkOfARun<'_>,
    ) -> Result<Option<usize>, RunStop> {
        work.charge_bytes(ByteWork::ReadingThrough, bytes_counted(rest.len()))?;
        if self.read_through.is_none() {
            work.charge_bytes(ByteWork::NeedlePrepared, bytes_counted(self.needle.len()))?;
            self.read_through = Some(twoway::Finder::new(self.needle));
        }
        let finder = self.read_through.as_ref().ok_or_else(malformed)?;
        Ok(finder.find(rest, self.needle))
    }

    fn places_of<'p>(&self, part: Range<usize>, piece: &'p [u8], from: usize) -> Option<&'p [u8]> {
        let after_the_part = self.needle.len().saturating_sub(part.end);
        piece.get(from.saturating_add(part.start)..piece.len().saturating_sub(after_the_part))
    }

    fn comparing_work(&self) -> u64 {
        ByteWork::Compare.whole_units_in(bytes_counted(self.needle.len()))
    }

    fn stands_at(
        &self,
        candidate: usize,
        piece: &[u8],
        work: &mut WorkOfARun<'_>,
    ) -> Result<bool, RunStop> {
        work.charge(self.comparing_work())?;
        let end = candidate.saturating_add(self.needle.len());
        Ok(piece.get(candidate..end).ok_or_else(malformed)? == self.needle)
    }

    fn pair_with_its_rarest_byte(&self) -> PairFinder<'n> {
        let commonness_at = |at: usize| {
            self.needle
                .get(at)
                .map_or(u8::MAX, |byte| commonness(*byte))
        };
        let before = self.rarest_at.checked_sub(1);
        let at = before
            .filter(|before| {
                commonness_at(*before) < commonness_at(self.rarest_at.saturating_add(1))
                    || self.rarest_at.saturating_add(1) == self.needle.len()
            })
            .unwrap_or(self.rarest_at);
        let pair = self
            .needle
            .get(at..at.saturating_add(2))
            .unwrap_or(self.needle);
        PairFinder {
            at,
            finder: memmem::Finder::new(pair),
        }
    }
}

fn paid_for_by(piece: &[u8], bytes_for_one: usize) -> usize {
    piece.len().checked_div(bytes_for_one).unwrap_or(0)
}

fn bytes_counted(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn rarest_byte(needle: &[u8], searched: u64) -> (usize, u8) {
    let worth_examining = usize::try_from(searched)
        .unwrap_or(usize::MAX)
        .div_ceil(BYTES_SEARCHED_THAT_PAY_FOR_EXAMINING_ONE)
        .min(BYTES_THE_RAREST_IS_CHOSEN_FROM);
    let mut rarest = (0, needle.first().copied().unwrap_or(0));
    let mut least = u8::MAX;
    for (at, byte) in needle.iter().take(worth_examining).enumerate() {
        if commonness(*byte) < least {
            least = commonness(*byte);
            rarest = (at, *byte);
        }
    }
    rarest
}

#[inline]
fn commonness(byte: u8) -> u8 {
    COMMONNESS.get(usize::from(byte)).copied().unwrap_or(0)
}

const COMMONNESS: [u8; 256] = commonness_of_every_byte();

const fn commonness_of_every_byte() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut rest: &mut [u8] = &mut table;
    let mut byte = 0u8;
    while let Some((first, others)) = rest.split_first_mut() {
        *first = commonness_in_ordinary_files(byte);
        byte = byte.wrapping_add(1);
        rest = others;
    }
    table
}

const fn commonness_in_ordinary_files(byte: u8) -> u8 {
    match byte {
        0 => 12,
        0xff | b' ' => 8,
        b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 7,
        b'a'..=b'z' | b'0'..=b'9' | b'\n' | b'\r' | b'.' | b'/' => 5,
        1..=8 | 0x24 | 0x44 | 0x45 | 0x48 | 0x83 | 0x89 | 0x8b | 0xcc => 4,
        b'!'..=b'~' => 3,
        _ => 2,
    }
}
