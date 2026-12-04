use std::cell::RefCell;

use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const SOURCE_READ_BYTES: u64 = 64 * 1024;
const HISTORY_KEPT_BYTES: u64 = 64 * 1024;
const MOST_WINDOWS_READ_AGAIN: usize = 4;

pub trait Pull {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    First,
    Again,
}

pub struct WindowSource<'o> {
    object: Object<'o>,
    at: u64,
    end: u64,
    reading: Reading,
}

impl<'o> WindowSource<'o> {
    pub fn new(object: Object<'o>, offset: u64, length: u64, reading: Reading) -> Self {
        Self {
            object,
            at: offset,
            end: offset.saturating_add(length),
            reading,
        }
    }
}

impl Pull for WindowSource<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let wanted = self.end.saturating_sub(self.at).min(SOURCE_READ_BYTES);
        if wanted == 0 {
            return Ok(false);
        }
        let held = into.len();
        into.resize(held.saturating_add(usize::try_from(wanted).unwrap_or(0)), 0);
        let fresh = into.get_mut(held..).unwrap_or_default();
        match self.reading {
            Reading::First => self.object.read_at(self.at, fresh)?,
            Reading::Again => self.object.read_again_at(self.at, fresh)?,
        }
        self.at = self.at.saturating_add(wanted);
        Ok(true)
    }
}

pub fn pull_all(source: &mut dyn Pull, most_held: u64) -> Result<PulledWhole, InputError> {
    let mut held = Some(Vec::new());
    let mut length = 0u64;
    let mut fresh = Vec::new();
    while source.pull(&mut fresh)? {
        length = length.saturating_add(u64::try_from(fresh.len()).unwrap_or(u64::MAX));
        if let Some(bytes) = &mut held {
            if length > most_held {
                held = None;
            } else {
                bytes.append(&mut fresh);
            }
        }
        fresh.clear();
    }
    Ok(match held {
        Some(bytes) => PulledWhole::Held(bytes),
        None => PulledWhole::Measured(length),
    })
}

pub enum PulledWhole {
    Held(Vec<u8>),
    Measured(u64),
}

pub type PullFactory<'o> = Box<dyn Fn() -> Box<dyn Pull + 'o> + 'o>;

pub struct Regenerated<'o> {
    factory: PullFactory<'o>,
    length: u64,
    reading: RefCell<Window<'o>>,
    reading_again: RefCell<Vec<Window<'o>>>,
    most_windows_read_again: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecoderMemory {
    pub each_source: u64,
    pub sources_together: u64,
}

struct Window<'o> {
    source: Box<dyn Pull + 'o>,
    start: u64,
    bytes: Vec<u8>,
    finished: bool,
}

impl<'o> Regenerated<'o> {
    pub fn new(factory: PullFactory<'o>, length: u64) -> Self {
        Self::reading_again_in(factory, length, MOST_WINDOWS_READ_AGAIN)
    }

    pub fn with_decoders_within(
        factory: PullFactory<'o>,
        length: u64,
        memory: DecoderMemory,
    ) -> Self {
        let fitting = memory
            .sources_together
            .checked_div(memory.each_source)
            .unwrap_or(u64::MAX);
        let most_windows = usize::try_from(fitting)
            .unwrap_or(usize::MAX)
            .clamp(1, MOST_WINDOWS_READ_AGAIN);
        Self::reading_again_in(factory, length, most_windows)
    }

    fn reading_again_in(factory: PullFactory<'o>, length: u64, most_windows: usize) -> Self {
        let reading = RefCell::new(Window::from_the_start(&factory));
        Self {
            factory,
            length,
            reading,
            reading_again: RefCell::new(Vec::new()),
            most_windows_read_again: most_windows,
        }
    }
}

impl<'o> Window<'o> {
    fn from_the_start(factory: &PullFactory<'o>) -> Self {
        Self {
            source: factory(),
            start: 0,
            bytes: Vec::new(),
            finished: false,
        }
    }

    fn end(&self) -> u64 {
        self.start
            .saturating_add(u64::try_from(self.bytes.len()).unwrap_or(u64::MAX))
    }

    fn forget_before(&mut self, offset: u64) {
        let keep_from = offset.saturating_sub(HISTORY_KEPT_BYTES);
        if keep_from <= self.start {
            return;
        }
        let dropped = usize::try_from(keep_from.saturating_sub(self.start))
            .unwrap_or(usize::MAX)
            .min(self.bytes.len());
        self.bytes.drain(..dropped);
        self.start = self
            .start
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
    }

    fn reach(&mut self, offset: u64, end: u64) -> Result<(), InputError> {
        self.forget_before(offset);
        while self.end() < end && !self.finished {
            if !self.source.pull(&mut self.bytes)? {
                self.finished = true;
            }
            self.forget_before(offset);
        }
        Ok(())
    }
}

impl ObjectBytes for Regenerated<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn start_over(&self) {
        *self.reading.borrow_mut() = Window::from_the_start(&self.factory);
        self.reading_again.borrow_mut().clear();
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut window = self.reading.borrow_mut();
        self.read_through(&mut window, offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut windows = self.reading_again.borrow_mut();
        let chosen = self.window_reading_again(&mut windows, offset);
        if chosen < windows.len().saturating_sub(1) {
            let window = windows.remove(chosen);
            windows.push(window);
        }
        let Some(window) = windows.last_mut() else {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted: u64::try_from(into.len()).unwrap_or(u64::MAX),
                length: self.length,
            });
        };
        self.read_through(window, offset, into)
    }
}

impl<'o> Regenerated<'o> {
    fn window_reading_again(&self, windows: &mut Vec<Window<'o>>, offset: u64) -> usize {
        let behind = |window: &Window<'o>| {
            (window.start <= offset).then(|| offset.saturating_sub(window.end()))
        };
        let nearest = windows
            .iter()
            .enumerate()
            .filter_map(|(index, window)| behind(window).map(|distance| (distance, index)))
            .min();
        match nearest {
            Some((distance, index)) if distance <= HISTORY_KEPT_BYTES => index,
            Some(_) if windows.len() < self.most_windows_read_again => {
                windows.push(Window::from_the_start(&self.factory));
                windows.len().saturating_sub(1)
            }
            None if windows.is_empty() => {
                windows.push(Window::from_the_start(&self.factory));
                0
            }
            Some((_, index)) => index,
            None => 0,
        }
    }

    fn read_through(
        &self,
        window: &mut Window<'o>,
        offset: u64,
        into: &mut [u8],
    ) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let beyond = InputError::BeyondTheEnd {
            offset,
            wanted,
            length: self.length,
        };
        let end = offset.checked_add(wanted).filter(|end| *end <= self.length);
        let Some(end) = end else {
            return Err(beyond);
        };
        if offset < window.start {
            *window = Window::from_the_start(&self.factory);
        }
        window.reach(offset, end)?;
        let from = usize::try_from(offset.saturating_sub(window.start)).unwrap_or(usize::MAX);
        let to = from.saturating_add(into.len());
        let Some(held) = window.bytes.get(from..to) else {
            return Err(beyond);
        };
        into.copy_from_slice(held);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::cell::Cell;
    use std::rc::Rc;

    use debar_platform::input::{InputError, ObjectBytes};

    use super::{DecoderMemory, Pull, PullFactory, Regenerated};

    const PIECE: usize = 64 * 1024;
    const PIECES: usize = 512;

    struct Counting {
        pieces_left: usize,
        next_byte: u8,
    }

    impl Pull for Counting {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            if self.pieces_left == 0 {
                return Ok(false);
            }
            self.pieces_left -= 1;
            for _ in 0..PIECE {
                into.push(self.next_byte);
                self.next_byte = self.next_byte.wrapping_add(1);
            }
            Ok(true)
        }
    }

    fn regenerated() -> Regenerated<'static> {
        let factory: PullFactory<'static> = Box::new(|| {
            Box::new(Counting {
                pieces_left: PIECES,
                next_byte: 0,
            })
        });
        Regenerated::new(factory, u64::try_from(PIECE * PIECES).unwrap())
    }

    struct Live(Rc<Cell<usize>>);

    impl Drop for Live {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    struct Decoding {
        counting: Counting,
        _live: Live,
    }

    impl Pull for Decoding {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            self.counting.pull(into)
        }
    }

    #[test]
    fn the_sources_read_again_together_hold_no_more_decoder_memory_than_allowed() {
        const DECODER_BYTES: u64 = 1 << 20;
        let live = Rc::new(Cell::new(0));
        let counted = Rc::clone(&live);
        let factory: PullFactory<'static> = Box::new(move || {
            counted.set(counted.get() + 1);
            Box::new(Decoding {
                counting: Counting {
                    pieces_left: PIECES,
                    next_byte: 0,
                },
                _live: Live(Rc::clone(&counted)),
            })
        });
        let object = Regenerated::with_decoders_within(
            factory,
            u64::try_from(PIECE * PIECES).unwrap(),
            DecoderMemory {
                each_source: DECODER_BYTES,
                sources_together: 2 * DECODER_BYTES,
            },
        );
        let reading_first = 1;
        let mut most_live = 0;
        let mut byte = [0u8];

        for quarter in [0, 1, 2, 3, 0, 2] {
            let offset = u64::try_from(quarter * PIECE * PIECES / 4).unwrap();
            object.read_again_at(offset, &mut byte).unwrap();
            assert_eq!(byte[0], u8::try_from(offset % 256).unwrap());
            most_live = most_live.max(live.get());
        }

        assert_eq!(most_live, reading_first + 2);
    }

    #[test]
    fn a_far_read_and_a_rewind_hold_a_bounded_window_not_the_bytes_between() {
        let object = regenerated();
        let far = u64::try_from(PIECE * PIECES - 1).unwrap();
        let most_held = 4 * PIECE;
        let mut byte = [0u8];

        object.read_at(far, &mut byte).unwrap();
        let after_the_far_read = object.reading.borrow().bytes.capacity();
        object.read_at(1, &mut byte).unwrap();
        object.read_at(far, &mut byte).unwrap();
        let after_a_rewind = object.reading.borrow().bytes.capacity();

        assert_eq!(byte[0], u8::try_from(far % 256).unwrap());
        assert!(
            after_the_far_read <= most_held && after_a_rewind <= most_held,
            "held {after_the_far_read} bytes after a far read and {after_a_rewind} after a rewind, for {} bytes",
            PIECE * PIECES
        );
    }
}
