use std::cell::RefCell;

use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::pdf::filter_chain::StreamWindow;
use crate::pdf::objects::Filter;
use crate::pulled::{Pull, Reading};

pub struct DecodedAgain<'o> {
    window: StreamWindow<'o>,
    filters: Vec<Filter>,
    length: u64,
    reading: RefCell<Option<Forward<'o>>>,
}

struct Forward<'o> {
    decoding: Box<dyn Pull + 'o>,
    at: u64,
    pending: Vec<u8>,
    from: usize,
}

impl<'o> DecodedAgain<'o> {
    pub fn new(window: StreamWindow<'o>, filters: &[Filter], length: u64) -> Self {
        Self {
            window,
            filters: filters.to_vec(),
            length,
            reading: RefCell::new(None),
        }
    }

    pub fn release_reading(&self) {
        *self.reading.borrow_mut() = None;
    }

    fn decoding_from_the_start(&self) -> Forward<'o> {
        Forward {
            decoding: self.window.decoding(&self.filters, Reading::Again),
            at: 0,
            pending: Vec::new(),
            from: 0,
        }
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
        let mut reading = self.reading.borrow_mut();
        let forward = match reading.take() {
            Some(forward) if forward.at <= offset => forward,
            Some(_) | None => self.decoding_from_the_start(),
        };
        let forward = reading.insert(forward);
        forward.read(offset, into, self.length)
    }
}

impl Forward<'_> {
    fn read(&mut self, offset: u64, into: &mut [u8], measured: u64) -> Result<(), InputError> {
        let mut filled = 0usize;
        while filled < into.len() {
            let held = self.pending.get(self.from..).unwrap_or_default();
            if held.is_empty() {
                self.pending.clear();
                self.from = 0;
                if !self.decoding.pull(&mut self.pending)? {
                    return Err(InputError::ChangedWhileScanned(
                        FileChange::ProducedAgainAtAnotherLength {
                            measured,
                            produced_again: self.at,
                        },
                    ));
                }
                continue;
            }
            let step = if self.at < offset {
                usize::try_from(offset.saturating_sub(self.at))
                    .unwrap_or(usize::MAX)
                    .min(held.len())
            } else {
                let room = into.get_mut(filled..).unwrap_or_default();
                let step = room.len().min(held.len());
                if let (Some(to), Some(copied)) = (room.get_mut(..step), held.get(..step)) {
                    to.copy_from_slice(copied);
                }
                filled = filled.saturating_add(step);
                step
            };
            self.from = self.from.saturating_add(step);
            self.at = self
                .at
                .saturating_add(u64::try_from(step).unwrap_or(u64::MAX));
        }
        Ok(())
    }
}
