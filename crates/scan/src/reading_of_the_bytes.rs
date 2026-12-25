use std::cell::Cell;
use std::rc::Rc;

use debar_formats::EverythingInTheObject;

#[derive(Clone)]
pub(crate) struct ReadingOfTheBytes {
    read: Rc<Cell<EverythingInTheObject>>,
    is_left_to_the_whole_handed_on: Rc<Cell<bool>>,
}

impl ReadingOfTheBytes {
    fn starting_as(read: EverythingInTheObject) -> Self {
        Self {
            read: Rc::new(Cell::new(read)),
            is_left_to_the_whole_handed_on: Rc::new(Cell::new(false)),
        }
    }

    pub(crate) fn of_other_bytes() -> Self {
        Self::starting_as(EverythingInTheObject::IsNotReadYet)
    }

    pub(crate) fn of_a_part_from_the_start(&self) -> Self {
        Self::starting_as(self.read.get().min(EverythingInTheObject::IsReadAtItsStart))
    }

    pub(crate) fn left_to_the_whole_handed_on(&self) -> Self {
        self.is_left_to_the_whole_handed_on.set(true);
        Self {
            read: Rc::clone(&self.read),
            is_left_to_the_whole_handed_on: Rc::new(Cell::new(false)),
        }
    }

    pub(crate) fn so_far(&self) -> EverythingInTheObject {
        match self.read.get() {
            EverythingInTheObject::IsNotReadYet if self.is_left_to_the_whole_handed_on.get() => {
                EverythingInTheObject::IsLeftToTheWholeHandedOn
            }
            read => read,
        }
    }

    pub(crate) fn has_come_to(&self, read: EverythingInTheObject) {
        if read == EverythingInTheObject::IsRead {
            self.read.set(read);
        }
    }
}
