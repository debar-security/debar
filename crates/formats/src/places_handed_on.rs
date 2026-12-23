use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;

const UNITS_FOR_A_PLACE_NOTED: u64 = 16;
const UNITS_FOR_A_PLACE_SOUGHT_IN_A_RUN: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PlaceOfAPart {
    Window(ObjectWindow),
    Scattered { told_apart_by: [u8; 32] },
}

pub struct PlacesHandedOn(ChargedList<PlaceOfAPart>);

impl PlacesHandedOn {
    #[must_use]
    pub fn within(memory: &BoundedMemory) -> Self {
        Self(ChargedList::within(memory))
    }

    pub fn note(&mut self, place: PlaceOfAPart, work: &WorkMeter) {
        if work
            .charge_within_the_budget(UNITS_FOR_A_PLACE_NOTED)
            .is_ok()
        {
            let _left_to_be_read_again_for_want_of_room = !self.0.pushed(place);
        }
    }

    pub(crate) fn of_a_run_that_ended(mut self) -> Rc<Self> {
        self.0.sort_unstable();
        Rc::new(self)
    }

    pub(crate) fn hold(&self, place: &PlaceOfAPart, work: &WorkMeter) -> Result<bool, InputError> {
        work.charge_within_the_budget(UNITS_FOR_A_PLACE_SOUGHT_IN_A_RUN)?;
        Ok(self.0.as_slice().binary_search(place).is_ok())
    }
}
