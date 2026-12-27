use std::cell::Cell;

use debar_platform::input::InputError;

use crate::accounts::WhereItLies;
use crate::deflate_decoder::StoredLengths;
use crate::folder_kept::{FolderKept, FolderSoFar};
use crate::held_bytes::BoundedMemory;
use crate::made_again::{MadeAgain, MadeFromPlaces, Making, Start};
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::block_stream::{
    BlockStream, OUTPUT_AT_ONCE, UNITS_TO_SET_A_DECODER_UP,
};
use crate::object::Object;

const MOST_BYTES_AN_INFLATING_DECODER_HOLDS: u64 = 128 * 1024;

pub struct InflatedInPlace<'o> {
    installer: Object<'o>,
    window: ObjectWindow,
    stored_lengths: StoredLengths,
    length: u64,
    lies: Cell<Option<Box<WhereItLies>>>,
}

pub fn inflated_in_place<'o>(
    installer: &Object<'o>,
    window: ObjectWindow,
    stored_lengths: StoredLengths,
    length: u64,
    lies: WhereItLies,
) -> MadeAgain<InflatedInPlace<'o>> {
    MadeAgain::new(InflatedInPlace {
        installer: installer.clone(),
        window,
        stored_lengths,
        length,
        lies: Cell::new(Some(Box::new(lies))),
    })
}

pub struct InflatedAgain<'o> {
    installer: Object<'o>,
    stream: BlockStream<'o>,
    units_to_set_it_up: u64,
    piece: Vec<u8>,
    nothing_before: FolderKept,
}

impl Making for InflatedAgain<'_> {
    fn next_piece(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let units = std::mem::take(&mut self.units_to_set_it_up);
        self.installer.work().charge_within_the_budget(units)?;
        let so_far = FolderSoFar {
            kept: &self.nothing_before,
            producing: None,
        };
        match self.stream.pull(&mut self.piece, OUTPUT_AT_ONCE, &so_far) {
            Ok(()) => {}
            Err(ModuleError::Input(failure)) => return Err(failure),
            Err(ModuleError::Damaged { .. } | ModuleError::Store(_)) => return Ok(false),
        }
        into.extend_from_slice(&self.piece);
        Ok(!self.piece.is_empty())
    }
}

impl<'o> MadeFromPlaces for InflatedInPlace<'o> {
    type Making = InflatedAgain<'o>;

    fn length(&self) -> u64 {
        self.length
    }

    fn start_for(&self, _: u64) -> Option<Start> {
        Some(Start {
            place: 0,
            made_before_it: 0,
        })
    }

    fn making_from(&self, _: usize) -> Option<Self::Making> {
        Some(InflatedAgain {
            installer: self.installer.clone(),
            stream: BlockStream::inflating_again(&self.installer, self.window, self.stored_lengths),
            units_to_set_it_up: UNITS_TO_SET_A_DECODER_UP,
            piece: Vec::new(),
            nothing_before: FolderKept::within(&BoundedMemory::default()),
        })
    }

    fn most_state_bytes(&self) -> u64 {
        MOST_BYTES_AN_INFLATING_DECODER_HOLDS
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.take()
    }
}
