use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::structures_used::{StructureRead, StructuresUsed};
use crate::iso_9660::volume::Volume;
use crate::object::Object;
use crate::strided_bytes::{Run, RunsInOrder};

const PIECE_BYTES: usize = 2048;
const UNITS_FOR_A_PIECE: u64 = 64;
const UNITS_TO_TELL_AN_EXTENT_APART: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    StoredAt(u64),
    Unwritten,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub content: Content,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PlacedExtent {
    position: u64,
    extent: Extent,
}

pub struct Extents {
    in_order: ChargedList<PlacedExtent>,
    length: u64,
}

pub enum FilledPart {
    Nothing,
    Filled(Extents),
    NoRoom,
}

pub struct RunsOfExtents<'e> {
    pub extents: &'e Extents,
    pub volume: &'e Volume,
}

impl RunsInOrder for RunsOfExtents<'_> {
    fn each_run(&self, each: &mut dyn FnMut(Run)) {
        for placed in self.extents.in_order.as_slice() {
            each(match placed.extent.content {
                Content::StoredAt(address) => {
                    Run::Stored(self.volume.run_from(address, placed.extent.length))
                }
                Content::Unwritten | Content::Missing => Run::Zeros(placed.extent.length),
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadHere {
    Whole,
    NotAllThere,
}

impl Extent {
    const fn after(self, skipped: u64) -> Self {
        Self {
            content: match self.content {
                Content::StoredAt(address) => Content::StoredAt(address.saturating_add(skipped)),
                Content::Unwritten => Content::Unwritten,
                Content::Missing => Content::Missing,
            },
            length: self.length.saturating_sub(skipped),
        }
    }

    fn goes_on_after(&self, last: &Self) -> bool {
        match (last.content, self.content) {
            (Content::StoredAt(before), Content::StoredAt(address)) => {
                before.checked_add(last.length) == Some(address)
            }
            (Content::Unwritten, Content::Unwritten) | (Content::Missing, Content::Missing) => true,
            (
                Content::StoredAt(_) | Content::Unwritten | Content::Missing,
                Content::StoredAt(_) | Content::Unwritten | Content::Missing,
            ) => false,
        }
    }
}

type ReaderOfABlankPiece<'r> = dyn Fn(u64, &[u8]) -> Result<(), InputError> + 'r;

impl Extents {
    pub fn are_those_of(&self, other: &Self) -> bool {
        self.in_order.as_slice() == other.in_order.as_slice()
    }

    pub fn units_to_tell_apart(&self) -> u64 {
        u64::try_from(self.in_order.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(UNITS_TO_TELL_AN_EXTENT_APART)
    }

    pub fn tell_apart(&self, told_apart: &mut Sha256) {
        for placed in self.in_order.as_slice() {
            let (kind, address) = match placed.extent.content {
                Content::StoredAt(address) => (0u8, address),
                Content::Unwritten => (1, 0),
                Content::Missing => (2, 0),
            };
            told_apart.update([kind]);
            told_apart.update(address.to_le_bytes());
            told_apart.update(placed.extent.length.to_le_bytes());
        }
    }

    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            in_order: ChargedList::within(memory),
            length: 0,
        }
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    #[must_use]
    pub fn read_on_in(&mut self, extent: Extent) -> bool {
        if extent.length == 0 {
            return true;
        }
        let position = self.length;
        self.length = position.saturating_add(extent.length);
        if let Some(last) = self.in_order.last_mut()
            && extent.goes_on_after(&last.extent)
        {
            last.extent.length = last.extent.length.saturating_add(extent.length);
            return true;
        }
        self.in_order.pushed(PlacedExtent { position, extent })
    }

    pub fn narrowed_to(mut self, from: u64, length: u64) -> Self {
        self.cut_to(from.saturating_add(length));
        let passed = self
            .in_order
            .as_slice()
            .partition_point(|placed| placed.position.saturating_add(placed.extent.length) <= from);
        self.in_order.remove_range(0, passed);
        self.in_order.for_each_mut(|placed| {
            placed.extent = placed.extent.after(from.saturating_sub(placed.position));
            placed.position = placed.position.saturating_sub(from);
        });
        self.length = self.length.saturating_sub(from);
        self
    }

    fn part(&self, from: u64, length: u64, memory: &BoundedMemory) -> Option<Self> {
        let mut part = Self::within(memory);
        while let Some(extent) = self
            .extent_at(from.saturating_add(part.length))
            .filter(|_| part.length < length)
        {
            let length = extent.length.min(length.saturating_sub(part.length));
            if !part.read_on_in(Extent { length, ..extent }) {
                return None;
            }
        }
        Some(part)
    }

    pub fn structure_read_in(
        &self,
        structure: StructureRead<'_>,
        position: u64,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        used.read_in_pieces(structure, volume, object, |at, _| {
            let extent = self.extent_at(position.saturating_add(at));
            Ok(extent.and_then(|extent| match extent.content {
                Content::StoredAt(address) => Some((address, extent.length)),
                Content::Unwritten | Content::Missing => None,
            }))
        })
    }

    pub fn stored_end(&self) -> Option<u64> {
        let last = self.in_order.as_slice().last()?.extent;
        match last.content {
            Content::StoredAt(address) => address.checked_add(last.length),
            Content::Unwritten | Content::Missing => None,
        }
    }

    pub fn narrowed_to_what_is_filled(
        self,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Option<Self>, InputError> {
        let filled = self.filled_from_and_up_to(&|_, _| Ok(()), volume, object)?;
        Ok(filled.map(|(from, end)| self.narrowed_to(from, end.saturating_sub(from))))
    }

    pub fn filled_part_beside(
        &self,
        what_is_blank: &ReaderOfABlankPiece<'_>,
        volume: &Volume,
        object: &Object<'_>,
        memory: &BoundedMemory,
    ) -> Result<FilledPart, InputError> {
        let filled = self.filled_from_and_up_to(what_is_blank, volume, object)?;
        Ok(match filled {
            None => FilledPart::Nothing,
            Some((from, end)) => self
                .part(from, end.saturating_sub(from), memory)
                .map_or(FilledPart::NoRoom, FilledPart::Filled),
        })
    }

    fn filled_from_and_up_to(
        &self,
        what_is_blank: &ReaderOfABlankPiece<'_>,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Option<(u64, u64)>, InputError> {
        let mut piece = [0u8; PIECE_BYTES];
        let mut at = 0u64;
        let mut filled: Option<(u64, u64)> = None;
        while at < self.length {
            object.work().charge_within_the_budget(UNITS_FOR_A_PIECE)?;
            let read = self.read_up_to(at, &mut piece, volume, object)?;
            let bytes = piece.get(..read).unwrap_or_default();
            if bytes.is_empty() {
                break;
            }
            let end = at.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            if is_one_byte_repeated(bytes) {
                what_is_blank(at, bytes)?;
            } else {
                filled = Some((filled.map_or(at, |(from, _)| from), end));
            }
            at = end;
        }
        Ok(filled)
    }

    pub fn as_far_as(&self, length: u64, memory: &BoundedMemory) -> Option<Self> {
        let mut shorter = Self::within(memory);
        for placed in self
            .in_order
            .as_slice()
            .iter()
            .take_while(|placed| placed.position < length)
        {
            if !shorter.in_order.pushed(*placed) {
                return None;
            }
        }
        shorter.length = self.length;
        shorter.cut_to(length);
        Some(shorter)
    }

    pub fn cut_to(&mut self, length: u64) {
        while let Some(last) = self.in_order.last_mut() {
            let left = length.saturating_sub(last.position);
            if left > 0 {
                last.extent.length = last.extent.length.min(left);
                break;
            }
            self.in_order.pop();
        }
        self.length = self.length.min(length);
    }

    pub fn without_a_missing_end(mut self) -> Self {
        if let Some(last) = self.in_order.last_mut()
            && last.extent.content == Content::Missing
        {
            self.length = last.position;
            self.in_order.pop();
        }
        self
    }

    pub fn extent_at(&self, position: u64) -> Option<Extent> {
        let placed = self.in_order.as_slice();
        let after = placed.partition_point(|extent| extent.position <= position);
        let found = placed.get(after.checked_sub(1)?)?;
        let extent = found.extent.after(position.checked_sub(found.position)?);
        (extent.length > 0).then_some(extent)
    }

    pub fn read_at(
        &self,
        position: u64,
        into: &mut [u8],
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<ReadHere, InputError> {
        let wanted = into.len();
        Ok(
            if self.read_up_to(position, into, volume, object)? == wanted {
                ReadHere::Whole
            } else {
                ReadHere::NotAllThere
            },
        )
    }

    pub fn read_up_to(
        &self,
        position: u64,
        into: &mut [u8],
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<usize, InputError> {
        let mut read = 0usize;
        let mut left = into;
        while !left.is_empty() {
            let at = position.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            let Some(extent) = self.extent_at(at) else {
                break;
            };
            let now = usize::try_from(extent.length)
                .unwrap_or(usize::MAX)
                .min(left.len());
            let (fresh, rest) = left.split_at_mut(now);
            match extent.content {
                Content::StoredAt(address) => {
                    if !volume.read_at_the_address(address, fresh, object)? {
                        break;
                    }
                }
                Content::Unwritten => fresh.fill(0),
                Content::Missing => break,
            }
            read = read.saturating_add(now);
            left = rest;
        }
        Ok(read)
    }
}

pub fn is_one_byte_repeated(bytes: &[u8]) -> bool {
    bytes.get(1..) == bytes.len().checked_sub(1).and_then(|end| bytes.get(..end))
}
