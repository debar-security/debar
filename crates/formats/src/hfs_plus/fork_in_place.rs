use std::cell::Cell;
use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use sha2::{Digest as _, Sha256};

use crate::accounts::{Accounts, WhereItLies};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::set_aside::holds_more_than_one_byte_value;
use crate::module::ObjectWindow;
use crate::object::{Object, Regenerable};

const UNITS_FOR_A_PIECE: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Piece {
    at: u64,
    lies: ObjectWindow,
}

pub struct ForkInPlace<'o> {
    volume: Object<'o>,
    pieces: ChargedList<Piece>,
    length: u64,
    lies: Cell<Option<Box<WhereItLies>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    Whole,
    NoRoom,
}

impl<'o> ForkInPlace<'o> {
    pub fn empty(volume: Object<'o>, memory: &BoundedMemory) -> Self {
        Self {
            volume,
            pieces: ChargedList::within(memory),
            length: 0,
            lies: Cell::new(None),
        }
    }

    pub fn goes_on_in(&mut self, lies: ObjectWindow) -> Result<Placed, InputError> {
        if lies.length == 0 {
            return Ok(Placed::Whole);
        }
        self.volume
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PIECE)?;
        let at = self.length;
        self.length = self.length.saturating_add(lies.length);
        if let Some(last) = self.pieces.last_mut()
            && last.lies.end() == lies.offset
        {
            last.lies.length = last.lies.length.saturating_add(lies.length);
            return Ok(Placed::Whole);
        }
        Ok(if self.pieces.pushed(Piece { at, lies }) {
            Placed::Whole
        } else {
            Placed::NoRoom
        })
    }

    pub fn holds_more_than_one_byte_value(&self) -> Result<bool, InputError> {
        let mut value = None;
        for piece in self.pieces.as_slice() {
            if holds_more_than_one_byte_value(&self.volume, piece.lies)? {
                return Ok(true);
            }
            let mut first = [0u8; 1];
            self.volume.read_at(piece.lies.offset, &mut first)?;
            if *value.get_or_insert(first) != first {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn digest(&self, work: &WorkMeter) -> Result<[u8; 32], InputError> {
        let pieces = u64::try_from(self.pieces.len()).unwrap_or(u64::MAX);
        work.charge_within_the_budget(pieces.saturating_add(2).saturating_mul(UNITS_FOR_A_PIECE))?;
        let mut hasher = Sha256::new();
        for piece in self.pieces.as_slice() {
            hasher.update(piece.lies.offset.to_be_bytes());
            hasher.update(piece.lies.length.to_be_bytes());
        }
        Ok(hasher.finalize().into())
    }

    pub fn into_an_object(self) -> Object<'o> {
        let work = self.volume.work();
        Object::kept(Rc::new(self), work)
    }

    pub fn accounted_for_in(self, accounts: Option<&Accounts>) -> Self {
        let mut lies = WhereItLies::noted_in(accounts);
        for piece in self.pieces.as_slice() {
            lies.read_on_from(piece.lies);
        }
        self.lies.set(Some(Box::new(lies)));
        self
    }

    pub fn each_window_of(
        &self,
        from: u64,
        to: u64,
        each: &mut dyn FnMut(ObjectWindow),
    ) -> Result<(), InputError> {
        let pieces = self.pieces.as_slice();
        let first =
            pieces.partition_point(|piece| piece.at.saturating_add(piece.lies.length) <= from);
        for piece in pieces.get(first..).unwrap_or_default() {
            if piece.at >= to {
                break;
            }
            self.volume
                .work()
                .charge_within_the_budget(UNITS_FOR_A_PIECE)?;
            let starts_at = from.max(piece.at);
            let ends_at = to.min(piece.at.saturating_add(piece.lies.length));
            each(ObjectWindow {
                offset: piece
                    .lies
                    .offset
                    .saturating_add(starts_at.saturating_sub(piece.at)),
                length: ends_at.saturating_sub(starts_at),
            });
        }
        Ok(())
    }

    pub fn part(
        &self,
        window: ObjectWindow,
        memory: &BoundedMemory,
    ) -> Result<Option<Self>, InputError> {
        let mut part = Self::empty(self.volume.clone(), memory);
        let mut placed = Ok(Placed::Whole);
        self.each_window_of(window.offset, window.end(), &mut |lies| {
            if matches!(placed, Ok(Placed::Whole)) {
                placed = part.goes_on_in(lies);
            }
        })?;
        Ok((placed? == Placed::Whole).then_some(part))
    }
}

impl ObjectBytes for ForkInPlace<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let beyond = InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: self.length,
        };
        if offset
            .checked_add(into.length())
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond);
        }
        let pieces = self.pieces.as_slice();
        let first =
            pieces.partition_point(|piece| piece.at.saturating_add(piece.lies.length) <= offset);
        let mut at = offset;
        let mut rest = into;
        for piece in pieces.get(first..).unwrap_or_default() {
            if rest.is_empty() {
                break;
            }
            self.volume
                .work()
                .charge_within_the_budget(UNITS_FOR_A_PIECE)?;
            let within = at.saturating_sub(piece.at);
            let taken = usize::try_from(piece.lies.length.saturating_sub(within))
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let (part, following) = rest.split_at_mut(taken);
            self.volume
                .read_at(piece.lies.offset.saturating_add(within), part)?;
            at = at.saturating_add(part.length());
            rest = following;
        }
        Ok(())
    }
}

impl Regenerable for ForkInPlace<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.take()
    }
}
