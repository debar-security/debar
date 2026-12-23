use std::cell::RefCell;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::WhereItLies;
use crate::object::Regenerable;
use crate::ole2::stream_bytes::ChainedStream;

pub struct StreamTail<'o> {
    stream: ChainedStream<'o>,
    from: u64,
    lies: RefCell<Option<Box<WhereItLies>>>,
}

impl<'o> StreamTail<'o> {
    pub const fn of(stream: ChainedStream<'o>, from: u64, lies: Option<Box<WhereItLies>>) -> Self {
        Self {
            stream,
            from,
            lies: RefCell::new(lies),
        }
    }
}

impl ObjectBytes for StreamTail<'_> {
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

impl Regenerable for StreamTail<'_> {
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
