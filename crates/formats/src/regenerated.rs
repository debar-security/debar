use std::cell::RefCell;

use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const DECODED_WINDOW_BYTES: usize = 64 * 1024;

pub trait ByteStream<'o>: Sized {
    fn from_the_start(source: &Object<'o>, largest_history: u64) -> Self;

    fn next_bytes(&mut self, into: &mut [u8]) -> Result<usize, InputError>;
}

pub enum Gathered {
    Held(Vec<u8>),
    Measured(u64),
}

impl Gathered {
    pub fn length(&self) -> u64 {
        match self {
            Self::Held(bytes) => bytes.as_slice().length(),
            Self::Measured(length) => *length,
        }
    }
}

pub fn gather<'o, S: ByteStream<'o>>(
    stream: &mut S,
    most_produced: u64,
    most_held: u64,
) -> Result<Gathered, InputError> {
    let mut held = Some(Vec::new());
    let mut produced = 0u64;
    let mut window = vec![0u8; DECODED_WINDOW_BYTES];
    while produced < most_produced {
        let room = usize::try_from(most_produced.saturating_sub(produced))
            .unwrap_or(usize::MAX)
            .min(window.len());
        let Some(into) = window.get_mut(..room) else {
            break;
        };
        let made = stream.next_bytes(into)?;
        let Some(fresh) = into.get(..made).filter(|fresh| !fresh.is_empty()) else {
            break;
        };
        produced = produced.saturating_add(fresh.length());
        if let Some(bytes) = &mut held {
            if produced > most_held {
                held = None;
            } else {
                bytes.extend_from_slice(fresh);
            }
        }
    }
    Ok(held.map_or(Gathered::Measured(produced), Gathered::Held))
}

pub struct Regenerated<'o, S> {
    source: Object<'o>,
    largest_history: u64,
    length: u64,
    reading: RefCell<Reading<S>>,
}

impl<'o, S: ByteStream<'o>> Regenerated<'o, S> {
    pub fn new(source: Object<'o>, largest_history: u64, length: u64) -> Self {
        let reading = RefCell::new(Reading::from_the_start(&source, largest_history));
        Self {
            source,
            largest_history,
            length,
            reading,
        }
    }
}

impl<'o, S: ByteStream<'o>> ObjectBytes for Regenerated<'o, S> {
    fn length(&self) -> u64 {
        self.length
    }

    fn start_over(&self) {
        *self.reading.borrow_mut() = Reading::from_the_start(&self.source, self.largest_history);
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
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
        if offset < reading.window_start {
            *reading = Reading::from_the_start(&self.source, self.largest_history);
        }
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let at = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
            let copied = reading.copy_from(at, rest)?;
            if copied == 0 {
                return Err(InputError::BeyondTheEnd {
                    offset: at,
                    wanted: rest.length(),
                    length: self.length,
                });
            }
            filled = filled.saturating_add(copied);
        }
        Ok(())
    }
}

struct Reading<S> {
    stream: S,
    window: Vec<u8>,
    window_start: u64,
    window_length: usize,
}

impl<'o, S: ByteStream<'o>> Reading<S> {
    fn from_the_start(source: &Object<'o>, largest_history: u64) -> Self {
        Self {
            stream: S::from_the_start(source, largest_history),
            window: vec![0u8; DECODED_WINDOW_BYTES],
            window_start: 0,
            window_length: 0,
        }
    }

    fn copy_from(&mut self, at: u64, into: &mut [u8]) -> Result<usize, InputError> {
        loop {
            let window_end = self
                .window_start
                .saturating_add(u64::try_from(self.window_length).unwrap_or(u64::MAX));
            if at < window_end {
                let skip = usize::try_from(at.saturating_sub(self.window_start)).unwrap_or(0);
                let available = self
                    .window
                    .get(skip..self.window_length)
                    .unwrap_or_default();
                let copied = available.len().min(into.len());
                if let (Some(to), Some(from)) = (into.get_mut(..copied), available.get(..copied)) {
                    to.copy_from_slice(from);
                }
                return Ok(copied);
            }
            let produced = self.stream.next_bytes(&mut self.window)?;
            if produced == 0 {
                return Ok(0);
            }
            self.window_start = window_end;
            self.window_length = produced;
        }
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;
    use debar_platform::input::{InputError, ObjectBytes};

    use super::{ByteStream, DECODED_WINDOW_BYTES, Regenerated};
    use crate::object::Object;

    struct NumberedWindows<'o> {
        source: Object<'o>,
        windows_made: u8,
    }

    impl<'o> ByteStream<'o> for NumberedWindows<'o> {
        fn from_the_start(source: &Object<'o>, _largest_history: u64) -> Self {
            Self {
                source: source.clone(),
                windows_made: 0,
            }
        }

        fn next_bytes(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
            self.windows_made = self.windows_made.wrapping_add(1);
            into.fill(self.windows_made);
            self.source.charge_decoded(into.len())?;
            Ok(into.len())
        }
    }

    #[test]
    fn a_regenerated_object_whose_read_failed_starts_over_so_no_window_stands_in_for_another()
    -> Result<(), InputError> {
        let one_window_of_work = u64::try_from(DECODED_WINDOW_BYTES / 256)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let work = WorkMeter::allowing(one_window_of_work);
        let source = Object::held(vec![0], work.clone());
        let window = u64::try_from(DECODED_WINDOW_BYTES).unwrap_or(u64::MAX);
        let regenerated = Object::regenerable(
            Box::new(Regenerated::<NumberedWindows<'_>>::new(
                source,
                0,
                window * 3,
            )),
            work.clone(),
        );
        let mut first = [0u8; 4];
        regenerated.read_at(0, &mut first)?;

        let second = regenerated.read_at(window, &mut [0u8; 4]);
        let mut first_again = [0u8; 4];
        work.uncharged_while(|| regenerated.read_at(0, &mut first_again))?;

        assert!(matches!(second, Err(InputError::WorkSpent)));
        assert_eq!(first, [1; 4]);
        assert_eq!(first_again, [1; 4]);
        Ok(())
    }
}
