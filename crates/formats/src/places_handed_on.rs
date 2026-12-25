use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;

const UNITS_FOR_A_PLACE_NOTED: u64 = 12;
const UNITS_FOR_A_PLACE_SORTED_IN_EACH_DOUBLING: u64 = 3;
const UNITS_FOR_A_PLACE_SOUGHT_IN_A_RUN: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlaceOfAPart {
    Window(ObjectWindow),
    Scattered { told_apart_by: [u8; 32] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TakenByTheScan {
    Scanned,
    WaitsAsExtraContent,
}

impl TakenByTheScan {
    const fn spares_handing_on_a_part(self, found_by: FoundBy) -> bool {
        match (self, found_by) {
            (Self::Scanned, FoundBy::TheReference | FoundBy::DebarAlone)
            | (Self::WaitsAsExtraContent, FoundBy::DebarAlone) => true,
            (Self::WaitsAsExtraContent, FoundBy::TheReference) => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct HandedOn {
    place: PlaceOfAPart,
    taken: TakenByTheScan,
}

pub struct PlacesHandedOn(ChargedList<HandedOn>);

impl PlacesHandedOn {
    #[must_use]
    pub fn within(memory: &BoundedMemory) -> Self {
        Self(ChargedList::within(memory))
    }

    pub fn note(&mut self, place: PlaceOfAPart, taken: TakenByTheScan, work: &WorkMeter) {
        let doublings = u64::from(self.0.len().saturating_add(1).ilog2());
        let units = UNITS_FOR_A_PLACE_SORTED_IN_EACH_DOUBLING
            .saturating_mul(doublings)
            .saturating_add(UNITS_FOR_A_PLACE_NOTED);
        if work.charge_within_the_budget(units).is_ok() {
            let _left_to_be_read_again_for_want_of_room = !self.0.pushed(HandedOn { place, taken });
        }
    }

    pub(crate) fn of_a_run_that_ended(mut self) -> Rc<Self> {
        self.0.sort_unstable();
        Rc::new(self)
    }

    pub(crate) fn spare_handing_on(
        &self,
        place: &PlaceOfAPart,
        found_by: FoundBy,
        work: &WorkMeter,
    ) -> Result<bool, InputError> {
        work.charge_within_the_budget(UNITS_FOR_A_PLACE_SOUGHT_IN_A_RUN)?;
        let places = self.0.as_slice();
        let first = places.partition_point(|handed_on| handed_on.place < *place);
        Ok(places.get(first).is_some_and(|handed_on| {
            handed_on.place == *place && handed_on.taken.spares_handing_on_a_part(found_by)
        }))
    }
}
