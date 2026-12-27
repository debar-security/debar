use std::cell::{Cell, RefCell};

use debar_matching::WorkMeter;
use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::pdf::ciphers::DECIPHERING_HELD_BYTES;
use crate::pdf::filter_chain::StreamWindow;
use crate::pdf::filters::{MOST_OUTPUT_PER_STEP, held_by_a_chain_of};
use crate::pdf::objects::{Filter, MOST_FILTERS};
use crate::pulled::{Pull, Reading};

const READINGS: usize = 2;
const HISTORY_KEPT_BYTES: usize = 64 * 1024;
const READ_IN_PIECES_OF: usize = 64 * 1024;
const ONE_PULL_HELD_BYTES: usize = 2 * MOST_OUTPUT_PER_STEP;
const RC_COUNTS_BYTES: usize = 2 * size_of::<usize>();
pub const READING_THROUGH_EVERY_FILTER_HELD_BYTES: usize =
    held_by_a_reading_through(MOST_FILTERS) + DECIPHERING_HELD_BYTES;

const fn held_by_a_reading_through(filters: usize) -> usize {
    held_by_a_chain_of(filters)
        .saturating_add(HISTORY_KEPT_BYTES)
        .saturating_add(READ_IN_PIECES_OF)
        .saturating_add(2 * ONE_PULL_HELD_BYTES)
}

pub struct DecodedAgain<'o> {
    window: StreamWindow<'o>,
    filters: Vec<Filter>,
    length: u64,
    readings: RefCell<Vec<Forward<'o>>>,
    decodings_started: Cell<u64>,
    reading_memory: BoundedMemory,
}

struct Forward<'o> {
    decoding: Box<dyn Pull + 'o>,
    start: u64,
    decoded: Vec<u8>,
    kept_within: Option<ChargedRoom>,
}

impl<'o> DecodedAgain<'o> {
    pub fn new(
        window: StreamWindow<'o>,
        filters: &[Filter],
        length: u64,
        reading_memory: &BoundedMemory,
    ) -> Self {
        Self {
            window,
            filters: filters.to_vec(),
            length,
            readings: RefCell::new(Vec::with_capacity(READINGS)),
            decodings_started: Cell::new(0),
            reading_memory: reading_memory.clone(),
        }
    }

    pub fn metered_by(&self, work: &WorkMeter, reading_memory: &BoundedMemory) -> Self {
        Self::new(
            self.window.clone().metered_by(work),
            &self.filters,
            self.length,
            reading_memory,
        )
    }

    pub fn held_by_its_entry(&self) -> usize {
        RC_COUNTS_BYTES
            .saturating_add(size_of::<Self>())
            .saturating_add(self.filters.capacity().saturating_mul(size_of::<Filter>()))
            .saturating_add(READINGS.saturating_mul(size_of::<Forward<'_>>()))
            .saturating_add(RC_COUNTS_BYTES)
            .saturating_add(
                self.window
                    .retry_points()
                    .len()
                    .saturating_mul(size_of::<Option<u64>>()),
            )
    }

    pub fn release_reading(&self) {
        self.readings.borrow_mut().clear();
    }

    #[cfg(test)]
    pub(crate) fn decodings_started(&self) -> u64 {
        self.decodings_started.get()
    }

    fn decoding_from_the_start(&self) -> Forward<'o> {
        self.decodings_started
            .set(self.decodings_started.get().saturating_add(1));
        let deciphering = if self.window.is_deciphered() {
            DECIPHERING_HELD_BYTES
        } else {
            0
        };
        let held = held_by_a_reading_through(self.filters.len()).saturating_add(deciphering);
        Forward {
            decoding: self.window.decoding(&self.filters, Reading::Again),
            start: 0,
            decoded: Vec::new(),
            kept_within: self
                .reading_memory
                .room_for(u64::try_from(held).unwrap_or(u64::MAX)),
        }
    }

    fn reading_for(&self, readings: &mut Vec<Forward<'o>>, offset: u64) -> usize {
        let nearest_behind = readings
            .iter()
            .enumerate()
            .filter(|(_, reading)| reading.start <= offset)
            .max_by_key(|(_, reading)| reading.end())
            .map(|(index, _)| index);
        if let Some(index) = nearest_behind {
            return index;
        }
        if readings.len() >= READINGS {
            readings.remove(0);
        }
        readings.push(self.decoding_from_the_start());
        readings.len().saturating_sub(1)
    }
}

impl ObjectBytes for DecodedAgain<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        let mut readings = self.readings.borrow_mut();
        let chosen = self.reading_for(&mut readings, offset);
        let mut reading = readings.remove(chosen);
        let mut read = Ok(());
        let mut at = offset;
        for piece in into.chunks_mut(READ_IN_PIECES_OF) {
            read = reading.read(at, piece, self.length);
            if read.is_err() {
                break;
            }
            at = at.saturating_add(u64::try_from(piece.len()).unwrap_or(u64::MAX));
        }
        if reading.kept_within.is_some() {
            readings.push(reading);
        }
        read
    }
}

impl Forward<'_> {
    fn end(&self) -> u64 {
        self.start
            .saturating_add(u64::try_from(self.decoded.len()).unwrap_or(u64::MAX))
    }

    fn read(&mut self, offset: u64, into: &mut [u8], measured: u64) -> Result<(), InputError> {
        let end = offset.saturating_add(u64::try_from(into.len()).unwrap_or(u64::MAX));
        self.forget_before(offset);
        let mut pulled = Vec::new();
        while self.end() < end {
            pulled.clear();
            if !self.decoding.pull(&mut pulled)? {
                return Err(InputError::ChangedWhileScanned(
                    FileChange::ProducedAgainAtAnotherLength {
                        measured,
                        produced_again: self.end(),
                    },
                ));
            }
            self.decoded.reserve_exact(pulled.len());
            self.decoded.extend_from_slice(&pulled);
            self.forget_before(offset);
        }
        let from = usize::try_from(offset.saturating_sub(self.start)).unwrap_or(usize::MAX);
        let held = self
            .decoded
            .get(from..from.saturating_add(into.len()))
            .ok_or(InputError::BeyondTheEnd {
                offset,
                wanted: u64::try_from(into.len()).unwrap_or(u64::MAX),
                length: measured,
            })?;
        into.copy_from_slice(held);
        Ok(())
    }

    fn forget_before(&mut self, offset: u64) {
        let history_kept = u64::try_from(HISTORY_KEPT_BYTES).unwrap_or(u64::MAX);
        let keep_from = offset.saturating_sub(history_kept).min(self.end());
        if keep_from <= self.start {
            return;
        }
        let forgotten = usize::try_from(keep_from.saturating_sub(self.start))
            .unwrap_or(usize::MAX)
            .min(self.decoded.len());
        self.decoded.drain(..forgotten);
        self.start = self
            .start
            .saturating_add(u64::try_from(forgotten).unwrap_or(u64::MAX));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use debar_matching::WorkMeter;
    use debar_platform::input::ObjectBytes;

    use super::DecodedAgain;
    use crate::held_bytes::BoundedMemory;
    use crate::object::Object;
    use crate::pdf::filter_chain::StreamWindow;

    const PAGE: usize = 16 * 1024;

    #[test]
    fn reading_two_rising_sequences_in_turn_decodes_the_stream_twice_at_most() {
        let pages = 256;
        let stream: Vec<u8> = (0..pages * PAGE)
            .map(|at| u8::try_from(at % 251).unwrap())
            .collect();
        let object = Object::held(stream.clone(), WorkMeter::unlimited());
        let length = u64::try_from(stream.len()).unwrap();
        let decoded = DecodedAgain::new(
            StreamWindow::new(object, 0, length),
            &[],
            length,
            &BoundedMemory::bounded_by(None),
        );
        let half = pages / 2;

        for page in 0..half {
            for at in [page, half + page] {
                let mut read = vec![0u8; PAGE];
                decoded
                    .read_at(u64::try_from(at * PAGE).unwrap(), &mut read)
                    .unwrap();
                assert_eq!(read, stream[at * PAGE..(at + 1) * PAGE]);
            }
        }

        assert!(
            decoded.decodings_started() <= 2,
            "{} decodings for two rising sequences",
            decoded.decodings_started()
        );
    }

    #[test]
    fn a_page_read_again_within_the_history_kept_does_not_start_over() {
        let stream: Vec<u8> = (0..8 * PAGE)
            .map(|at| u8::try_from(at % 241).unwrap())
            .collect();
        let object = Object::held(stream.clone(), WorkMeter::unlimited());
        let length = u64::try_from(stream.len()).unwrap();
        let decoded = DecodedAgain::new(
            StreamWindow::new(object, 0, length),
            &[],
            length,
            &BoundedMemory::bounded_by(None),
        );

        for page in [0, 1, 2, 1, 3, 2, 4] {
            let mut read = vec![0u8; PAGE];
            decoded
                .read_at(u64::try_from(page * PAGE).unwrap(), &mut read)
                .unwrap();
            assert_eq!(read, stream[page * PAGE..(page + 1) * PAGE]);
        }

        assert_eq!(decoded.decodings_started(), 1);
    }

    #[test]
    fn a_reading_that_does_not_fit_its_memory_reads_the_same_bytes_and_holds_nothing_after() {
        let stream: Vec<u8> = (0..8 * PAGE)
            .map(|at| u8::try_from(at % 239).unwrap())
            .collect();
        let object = Object::held(stream.clone(), WorkMeter::unlimited());
        let length = u64::try_from(stream.len()).unwrap();
        let no_room = BoundedMemory::bounded_by(Some(0));
        let decoded =
            DecodedAgain::new(StreamWindow::new(object, 0, length), &[], length, &no_room);

        for page in [0, 1, 2, 1, 3] {
            let mut read = vec![0u8; PAGE];
            decoded
                .read_at(u64::try_from(page * PAGE).unwrap(), &mut read)
                .unwrap();
            assert_eq!(read, stream[page * PAGE..(page + 1) * PAGE]);
            assert_eq!(no_room.held(), 0);
            assert!(decoded.readings.borrow().is_empty());
        }

        assert_eq!(decoded.decodings_started(), 5);
    }
}
