use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::module::{ObjectWindow, Part, PartBytes, PartRole};
use crate::object::{Object, Regenerable};
use crate::pulled::Reading;

const UNITS_TO_HAND_A_FILE_ON: u64 = 1_500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strided {
    pub first_piece_at: u64,
    pub skipped_in_the_first_piece: u64,
    pub piece_bytes: u64,
    pub stride: u64,
    pub length: u64,
    pub between_the_pieces: BetweenThePieces,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BetweenThePieces {
    NothingOfAFile,
    OtherContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    Stored(Strided),
    Zeros(u64),
}

pub trait RunsInOrder {
    fn each_run(&self, each: &mut dyn FnMut(Run));
}

impl RunsInOrder for [Strided] {
    fn each_run(&self, each: &mut dyn FnMut(Run)) {
        self.iter().copied().map(Run::Stored).for_each(each);
    }
}

impl Run {
    pub const fn length(&self) -> u64 {
        match self {
            Self::Stored(run) => run.length,
            Self::Zeros(length) => *length,
        }
    }
}

impl Strided {
    pub const fn contiguous(window: ObjectWindow) -> Self {
        Self {
            first_piece_at: window.offset,
            skipped_in_the_first_piece: 0,
            piece_bytes: window.length,
            stride: window.length,
            length: window.length,
            between_the_pieces: BetweenThePieces::NothingOfAFile,
        }
    }

    pub fn cut_to(self, length: u64) -> Self {
        Self {
            length: self.length.min(length),
            ..self
        }
    }

    fn piece_from(&self, position: u64) -> Option<ObjectWindow> {
        let left = self.length.checked_sub(position).filter(|left| *left > 0)?;
        let within = position.checked_add(self.skipped_in_the_first_piece)?;
        let piece = within.checked_div(self.piece_bytes)?;
        let into_it = within.checked_rem(self.piece_bytes)?;
        Some(ObjectWindow {
            offset: self
                .first_piece_at
                .checked_add(piece.checked_mul(self.stride)?)?
                .checked_add(into_it)?,
            length: self.piece_bytes.saturating_sub(into_it).min(left),
        })
    }

    pub fn end(&self) -> u64 {
        self.length
            .checked_sub(1)
            .and_then(|last| self.piece_from(last))
            .map_or(self.first_piece_at, |last| last.end())
    }

    pub fn starts_at(&self) -> u64 {
        self.first_piece_at
            .saturating_add(self.skipped_in_the_first_piece)
    }

    pub fn length_before(&self, end: u64) -> u64 {
        let Some(room) = end
            .checked_sub(self.first_piece_at)
            .filter(|_| self.stride > 0)
        else {
            return 0;
        };
        let whole = room.checked_div(self.stride).unwrap_or(0);
        let rest = room
            .checked_rem(self.stride)
            .unwrap_or(0)
            .min(self.piece_bytes);
        whole
            .saturating_mul(self.piece_bytes)
            .saturating_add(rest)
            .saturating_sub(self.skipped_in_the_first_piece)
            .min(self.length)
    }

    pub fn as_one_window(&self) -> Option<ObjectWindow> {
        let first = self.piece_from(0)?;
        (first.length == self.length).then_some(first)
    }

    pub fn each_window(&self, each: &mut dyn FnMut(ObjectWindow) -> bool) -> bool {
        if self.between_the_pieces == BetweenThePieces::NothingOfAFile {
            let offset = self.starts_at();
            return self.length == 0
                || each(ObjectWindow {
                    offset,
                    length: self.end().saturating_sub(offset),
                });
        }
        let mut position = 0u64;
        while let Some(piece) = self.piece_from(position) {
            if !each(piece) {
                return false;
            }
            position = position.saturating_add(piece.length);
        }
        true
    }
}

pub struct ScatteredBytes<'o> {
    object: Object<'o>,
    runs: ChargedList<PlacedRun>,
    length: u64,
    accounts: Option<Accounts>,
}

#[derive(Debug, Clone, Copy)]
struct PlacedRun {
    position: u64,
    run: Run,
}

enum Piece {
    Stored(ObjectWindow),
    Zeros(u64),
}

impl Piece {
    const fn length(&self) -> u64 {
        match self {
            Self::Stored(window) => window.length,
            Self::Zeros(length) => *length,
        }
    }
}

impl<'o> ScatteredBytes<'o> {
    pub fn of(
        object: Object<'o>,
        runs: &(impl RunsInOrder + ?Sized),
        memory: &BoundedMemory,
        accounts: Option<&Accounts>,
    ) -> Option<Self> {
        let mut placed = ChargedList::within(memory);
        let mut length = 0u64;
        let mut has_room = true;
        runs.each_run(&mut |run| {
            if has_room && run.length() > 0 {
                has_room = placed.pushed(PlacedRun {
                    position: length,
                    run,
                });
                length = length.saturating_add(run.length());
            }
        });
        has_room.then_some(Self {
            object,
            runs: placed,
            length,
            accounts: accounts.cloned(),
        })
    }

    fn piece_from(&self, position: u64) -> Option<Piece> {
        let runs = self.runs.as_slice();
        let after = runs.partition_point(|placed| placed.position <= position);
        let placed = runs.get(after.checked_sub(1)?)?;
        let within = position.checked_sub(placed.position)?;
        match placed.run {
            Run::Stored(run) => run.piece_from(within).map(Piece::Stored),
            Run::Zeros(length) => length
                .checked_sub(within)
                .filter(|left| *left > 0)
                .map(Piece::Zeros),
        }
    }

    fn read_by(&self, offset: u64, into: &mut [u8], reading: Reading) -> Result<(), InputError> {
        let wanted = into.length();
        let mut position = offset;
        let mut left = into;
        while !left.is_empty() {
            let piece = self.piece_from(position).ok_or(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            })?;
            let now = usize::try_from(piece.length())
                .unwrap_or(usize::MAX)
                .min(left.len());
            let (fresh, rest) = left.split_at_mut(now);
            match (piece, reading) {
                (Piece::Zeros(_), Reading::First | Reading::Again) => fresh.fill(0),
                (Piece::Stored(piece), Reading::First) => {
                    self.object.read_at(piece.offset, fresh)?;
                }
                (Piece::Stored(piece), Reading::Again) => {
                    self.object.read_again_at(piece.offset, fresh)?;
                }
            }
            position = position.saturating_add(u64::try_from(now).unwrap_or(u64::MAX));
            left = rest;
        }
        Ok(())
    }
}

impl ObjectBytes for ScatteredBytes<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_by(offset, into, Reading::First)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_by(offset, into, Reading::Again)
    }
}

impl Regenerable for ScatteredBytes<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        let accounts = self.accounts.as_ref()?;
        let mut lies = WhereItLies::noted_in(Some(accounts));
        for placed in self.runs.as_slice() {
            if let Run::Stored(run) = placed.run {
                run.each_window(&mut |window| {
                    lies.read_on_from(window);
                    true
                });
            }
        }
        Some(Box::new(lies))
    }
}

fn part_bytes_of<'o>(
    object: &Object<'o>,
    runs: &(impl RunsInOrder + ?Sized),
    memory: &BoundedMemory,
    accounts: Option<&Accounts>,
) -> Option<PartBytes<'o>> {
    let mut only_run = None;
    let mut count = 0usize;
    runs.each_run(&mut |run| {
        count = count.saturating_add(1);
        only_run = Some(run);
    });
    if count == 1
        && let Some(Run::Stored(run)) = only_run
        && let Some(ObjectWindow { offset, length }) = run.as_one_window()
    {
        return Some(PartBytes::Window { offset, length });
    }
    ScatteredBytes::of(object.clone(), runs, memory, accounts)
        .map(|scattered| PartBytes::Regenerable(Box::new(scattered)))
}

pub fn file_of_an_image<'o>(
    image: &Object<'o>,
    runs: &(impl RunsInOrder + ?Sized),
    found_by: FoundBy,
    context: &ModuleContext,
) -> Result<Option<Part<'o>>, InputError> {
    context
        .work()
        .charge_within_the_budget(UNITS_TO_HAND_A_FILE_ON)?;
    let bytes = part_bytes_of(
        image,
        runs,
        context.regenerated_reading(),
        context.accounts(),
    );
    Ok(bytes.map(|bytes| Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windows_of(between_the_pieces: BetweenThePieces) -> Vec<(u64, u64)> {
        let run = Strided {
            first_piece_at: 100,
            skipped_in_the_first_piece: 0,
            piece_bytes: 10,
            stride: 30,
            length: 25,
            between_the_pieces,
        };
        let mut windows = Vec::new();
        run.each_window(&mut |window| {
            windows.push((window.offset, window.length));
            true
        });
        windows
    }

    #[test]
    fn a_files_windows_hold_what_lies_between_its_pieces_only_where_no_file_can() {
        assert_eq!(windows_of(BetweenThePieces::NothingOfAFile), [(100, 65)]);
        assert_eq!(
            windows_of(BetweenThePieces::OtherContent),
            [(100, 10), (130, 10), (160, 5)]
        );
    }
}
