use std::cell::RefCell;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::WhereItLies;
use crate::object::Regenerable;

pub struct StreamTail<S> {
    stream: S,
    from: u64,
    lies: RefCell<Option<Box<WhereItLies>>>,
}

impl<S: Regenerable> StreamTail<S> {
    pub const fn of(stream: S, from: u64, lies: Option<Box<WhereItLies>>) -> Self {
        Self {
            stream,
            from,
            lies: RefCell::new(lies),
        }
    }
}

impl<S: Regenerable> ObjectBytes for StreamTail<S> {
    fn length(&self) -> u64 {
        self.stream.length().saturating_sub(self.from)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.stream.read_at(self.from.saturating_add(offset), into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.stream
            .read_again_at(self.from.saturating_add(offset), into)
    }
}

impl<S: Regenerable> Regenerable for StreamTail<S> {
    fn release_reading_state(&self) {
        self.stream.release_reading_state();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        self.stream.most_reading_state_bytes()
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.borrow_mut().take()
    }

    fn waits_holding_only_its_place(&self) -> bool {
        self.stream.waits_holding_only_its_place()
    }
}
