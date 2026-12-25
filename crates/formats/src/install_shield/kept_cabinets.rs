use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptCabinet {
    pub number: u32,
    pub window: ObjectWindow,
    pub files_were_read_from_it: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    Yes,
    TurnedAway,
    NoRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondOfANumber {
    IsTurnedAwayAsTheReferenceDoes,
    IsKept,
}

pub struct KeptCabinets {
    cabinets: ChargedList<KeptCabinet>,
    second_of_a_number: SecondOfANumber,
    one_lies_at_its_own_number: bool,
}

impl KeptCabinets {
    pub fn none_yet(memory: &BoundedMemory, second_of_a_number: SecondOfANumber) -> Self {
        Self {
            cabinets: ChargedList::within(memory),
            second_of_a_number,
            one_lies_at_its_own_number: false,
        }
    }

    pub fn keep(&mut self, cabinet: KeptCabinet) -> Kept {
        if self.one_lies_at_its_own_number
            && self.second_of_a_number == SecondOfANumber::IsTurnedAwayAsTheReferenceDoes
        {
            return Kept::TurnedAway;
        }
        let place = u32::try_from(self.cabinets.len()).unwrap_or(u32::MAX);
        self.one_lies_at_its_own_number |= place == cabinet.number;
        if self.cabinets.pushed(cabinet) {
            Kept::Yes
        } else {
            Kept::NoRoom
        }
    }

    pub fn count(&self) -> usize {
        self.cabinets.len()
    }

    pub fn put_in_order_of_their_numbers(&mut self) {
        self.cabinets
            .sort_by_key(|cabinet| (cabinet.number, cabinet.window.offset));
    }

    pub fn put_in_order_of_their_places(&mut self) {
        self.cabinets.sort_by_key(|cabinet| cabinet.window.offset);
    }

    fn place_of_the_first(&self, number: u32) -> Option<usize> {
        let cabinets = self.cabinets.as_slice();
        let at = cabinets.partition_point(|cabinet| cabinet.number < number);
        cabinets
            .get(at)
            .is_some_and(|cabinet| cabinet.number == number)
            .then_some(at)
    }

    pub fn first_of_the_number(&self, number: u32) -> Option<ObjectWindow> {
        self.place_of_the_first(number).and_then(|at| self.at(at))
    }

    pub fn files_were_read_from(&mut self, number: u32) {
        if let Some(at) = self.place_of_the_first(number)
            && let Some(cabinet) = self.cabinets.get_mut(at)
        {
            cabinet.files_were_read_from_it = true;
        }
    }

    pub fn no_file_was_read_from(&self, place: usize) -> bool {
        self.cabinets
            .as_slice()
            .get(place)
            .is_some_and(|cabinet| !cabinet.files_were_read_from_it)
    }

    pub fn at(&self, place: usize) -> Option<ObjectWindow> {
        self.cabinets
            .as_slice()
            .get(place)
            .map(|cabinet| cabinet.window)
    }
}
