use std::collections::BTreeMap;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::GrowingRoom;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain, UnitOfAStream};
use crate::ole2::visited::Visited;

const MOST_TIMES_A_STREAM_IS_READ: u64 = 32;
const BYTES_WALKED_IN_THE_TIME_ONE_IS_READ: u64 = 4;
const BYTES_READ_IN_THE_TIME_OF_A_STEP: u64 = 64;
const BITMAPS: u64 = 2;
const PLACE_HELD_BYTES: u64 = 64;

pub enum NotOpened {
    ReadTooOften,
    WithoutMemory,
}

pub struct StreamsReadAgain {
    left: BTreeMap<UnitOfAStream, u64>,
    sectors: Visited,
    mini_sectors: Visited,
    left_beside_the_streams: u64,
    held: GrowingRoom,
}

impl StreamsReadAgain {
    pub fn none_yet(sectors: &Sectors<'_>) -> Option<Self> {
        let charge = sectors.visited_charge_for_each_of(BITMAPS)?;
        Some(Self {
            left: BTreeMap::new(),
            sectors: Visited::new(&charge),
            mini_sectors: Visited::new(&charge),
            left_beside_the_streams: allowed_for(sectors.document().length()),
            held: sectors.memory().growing_room(),
        })
    }

    pub fn opened<'o>(
        &mut self,
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
    ) -> Result<Result<ChainedStream<'o>, NotOpened>, InputError> {
        let first_unit = chain.first_unit(sectors);
        let left = self.left.get(&first_unit).copied();
        if left == Some(0) || !self.has_a_step_left() {
            return Ok(Err(NotOpened::ReadTooOften));
        }
        if left.is_none() && !self.held.grown_by(PLACE_HELD_BYTES) {
            sectors.note_reading_refused();
            return Ok(Err(NotOpened::WithoutMemory));
        }
        let mut allowed = left.unwrap_or(0);
        let mut shares_too_much = false;
        let measured = ChainedStream::measured_while(sectors, chain, &mut |unit, bytes| {
            if self.is_read_for_the_first_time(unit) {
                allowed = allowed.saturating_add(allowed_for(bytes));
            } else if left.is_none() {
                shares_too_much = !self.is_left_beside_the_streams(allowed_for(bytes));
                allowed = allowed.saturating_add(allowed_for(bytes));
            }
            !shares_too_much
        })?;
        let stream = measured.filter(|_| !shares_too_much);
        let walked = stream.as_ref().map_or(allowed, |stream| {
            stream
                .length()
                .div_ceil(BYTES_WALKED_IN_THE_TIME_ONE_IS_READ)
        });
        self.left.insert(first_unit, allowed.saturating_sub(walked));
        Ok(match stream {
            Some(stream) => Ok(stream),
            None if shares_too_much => Err(NotOpened::ReadTooOften),
            None => Err(NotOpened::WithoutMemory),
        })
    }

    pub fn may_read_more_of(&self, sectors: &Sectors<'_>, chain: StreamChain) -> bool {
        self.left
            .get(&chain.first_unit(sectors))
            .is_some_and(|left| *left > 0)
    }

    pub fn has_read(&mut self, sectors: &Sectors<'_>, chain: StreamChain, bytes: u64) {
        if let Some(left) = self.left.get_mut(&chain.first_unit(sectors)) {
            *left = left.saturating_sub(bytes.max(BYTES_READ_IN_THE_TIME_OF_A_STEP));
        }
    }

    pub fn has_a_step_left(&mut self) -> bool {
        self.is_left_beside_the_streams(BYTES_READ_IN_THE_TIME_OF_A_STEP)
    }

    fn is_left_beside_the_streams(&mut self, bytes: u64) -> bool {
        let left = self.left_beside_the_streams.checked_sub(bytes);
        self.left_beside_the_streams = left.unwrap_or(0);
        left.is_some()
    }

    fn is_read_for_the_first_time(&mut self, unit: UnitOfAStream) -> bool {
        let read = if unit.in_the_mini_stream {
            &mut self.mini_sectors
        } else {
            &mut self.sectors
        };
        read.first_visit(unit.number)
    }
}

const fn allowed_for(bytes: u64) -> u64 {
    bytes.saturating_mul(MOST_TIMES_A_STREAM_IS_READ)
}
