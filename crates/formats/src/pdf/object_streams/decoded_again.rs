use std::cell::{Cell, RefCell};

use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::pdf::filter_chain::StreamWindow;
use crate::pdf::objects::Filter;
use crate::pulled::{Pull, Reading};

const READINGS: usize = 2;
const HISTORY_KEPT_BYTES: u64 = 64 * 1024;

pub struct DecodedAgain<'o> {
    window: StreamWindow<'o>,
    filters: Vec<Filter>,
    length: u64,
    readings: RefCell<Vec<Forward<'o>>>,
    decodings_started: Cell<u64>,
}

struct Forward<'o> {
    decoding: Box<dyn Pull + 'o>,
    start: u64,
    decoded: Vec<u8>,
}

impl<'o> DecodedAgain<'o> {
    pub fn new(window: StreamWindow<'o>, filters: &[Filter], length: u64) -> Self {
        Self {
            window,
            filters: filters.to_vec(),
            length,
            readings: RefCell::new(Vec::with_capacity(READINGS)),
            decodings_started: Cell::new(0),
        }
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
        Forward {
            decoding: self.window.decoding(&self.filters, Reading::Again),
            start: 0,
            decoded: Vec::new(),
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
        let read = reading.read(offset, into, self.length);
        readings.push(reading);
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
        while self.end() < end {
            if !self.decoding.pull(&mut self.decoded)? {
                return Err(InputError::ChangedWhileScanned(
                    FileChange::ProducedAgainAtAnotherLength {
                        measured,
                        produced_again: self.end(),
                    },
                ));
            }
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
        let keep_from = offset.saturating_sub(HISTORY_KEPT_BYTES).min(self.end());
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
        let decoded = DecodedAgain::new(StreamWindow::new(object, 0, length), &[], length);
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
        let decoded = DecodedAgain::new(StreamWindow::new(object, 0, length), &[], length);

        for page in [0, 1, 2, 1, 3, 2, 4] {
            let mut read = vec![0u8; PAGE];
            decoded
                .read_at(u64::try_from(page * PAGE).unwrap(), &mut read)
                .unwrap();
            assert_eq!(read, stream[page * PAGE..(page + 1) * PAGE]);
        }

        assert_eq!(decoded.decodings_started(), 1);
    }
}
