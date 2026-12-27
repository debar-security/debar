use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::accounts::WhereItLies;
use crate::deflate_decoder::StoredLengths;
use crate::folder_kept::{FolderKept, FolderSoFar};
use crate::held_bytes::BoundedMemory;
use crate::made_again::{MadeAgain, MadeFromPlaces, Making, Places, Start};
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::block_stream::{
    BlockStream, InflatingPlace, MOST_BYTES_AN_INFLATING_DECODER_HOLDS, OUTPUT_AT_ONCE,
    UNITS_TO_SET_A_DECODER_UP,
};
use crate::object::Object;

pub struct InflatedInPlace<'o> {
    installer: Object<'o>,
    window: ObjectWindow,
    stored_lengths: StoredLengths,
    length: u64,
    passed: Option<PlacesPassed>,
    lies: Cell<Option<Box<WhereItLies>>>,
}

#[derive(Clone)]
struct PlacesPassed(Rc<RefCell<Places<PlacePassed>>>);

enum PlacePassed {
    TheStart,
    Further(InflatingPlace),
}

impl PlacePassed {
    const fn made_before_it(&self) -> u64 {
        match self {
            Self::TheStart => 0,
            Self::Further(place) => place.made_before_it(),
        }
    }
}

impl PlacesPassed {
    fn the_start_within(memory: &BoundedMemory) -> Option<Self> {
        let mut places = Places::within(memory);
        places
            .the_first_fits(0, PlacePassed::TheStart, 0)
            .then(|| Self(Rc::new(RefCell::new(places))))
    }

    fn last_before(&self, offset: u64) -> Option<Start> {
        let places = self.0.borrow();
        let place = places.last_made_up_to(offset, PlacePassed::made_before_it)?;
        Some(Start {
            place,
            made_before_it: places.place(place)?.made_before_it(),
        })
    }

    fn note_where_it_stands(&self, stream: &BlockStream<'_>) {
        let mut places = self.0.borrow_mut();
        let at = stream.produced();
        let bytes_held = stream.bytes_a_place_holds();
        if places.wants_one_at(at, bytes_held)
            && let Some(place) = stream.inflating_place()
        {
            places.the_first_fits(at, PlacePassed::Further(place), bytes_held);
        }
    }
}

pub fn inflated_in_place<'o>(
    installer: &Object<'o>,
    window: ObjectWindow,
    stored_lengths: StoredLengths,
    length: u64,
    memory: &BoundedMemory,
    lies: WhereItLies,
) -> MadeAgain<InflatedInPlace<'o>> {
    MadeAgain::new(InflatedInPlace {
        installer: installer.clone(),
        window,
        stored_lengths,
        length,
        passed: PlacesPassed::the_start_within(memory),
        lies: Cell::new(Some(Box::new(lies))),
    })
}

pub struct InflatedAgain<'o> {
    installer: Object<'o>,
    stream: BlockStream<'o>,
    units_to_set_it_up: u64,
    piece: Vec<u8>,
    passed: Option<PlacesPassed>,
    nothing_before: FolderKept,
}

impl Making for InflatedAgain<'_> {
    fn next_piece(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let units = std::mem::take(&mut self.units_to_set_it_up);
        self.installer.work().charge_within_the_budget(units)?;
        if let Some(passed) = &self.passed {
            passed.note_where_it_stands(&self.stream);
        }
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

    fn start_for(&self, offset: u64) -> Option<Start> {
        match &self.passed {
            Some(passed) => passed.last_before(offset),
            None => Some(Start {
                place: 0,
                made_before_it: 0,
            }),
        }
    }

    fn making_from(&self, place: usize) -> Option<Self::Making> {
        let passed = self.passed.as_ref().map(|passed| passed.0.borrow());
        let from = match passed.as_ref().and_then(|passed| passed.place(place)) {
            Some(PlacePassed::Further(place)) => Some(place),
            Some(PlacePassed::TheStart) | None => None,
        };
        Some(InflatedAgain {
            installer: self.installer.clone(),
            stream: BlockStream::inflating_again(
                &self.installer,
                self.window,
                self.stored_lengths,
                from,
            ),
            passed: self.passed.clone(),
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
