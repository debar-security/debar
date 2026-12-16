use std::cell::RefCell;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::module::ModuleError;
use crate::object::{Object, Regenerable};

const SOURCE_READ_BYTES: u64 = 64 * 1024;
const HISTORY_KEPT_BYTES: u64 = 64 * 1024;
const MOST_WINDOWS_READ_AGAIN: usize = 4;
const READ_PIECE_BYTES: u64 = 64 * 1024;
const PULLED_AHEAD_KEPT_BYTES: u64 = 64 * 1024;
const WINDOW_SPAN_BYTES: u64 = HISTORY_KEPT_BYTES
    .saturating_add(READ_PIECE_BYTES)
    .saturating_add(PULLED_AHEAD_KEPT_BYTES);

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

pub fn pull_into(
    source: &mut dyn Pull,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<u64, ModuleError> {
    let mut length = 0u64;
    let mut fresh = Vec::new();
    while source.pull(&mut fresh)? {
        length = length.saturating_add(fresh.as_slice().length());
        write_within(production, &fresh, most_written)?;
        fresh.clear();
    }
    Ok(length)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceHolds {
    pub state: u64,
    pub pulled_at_once: u64,
}

impl SourceHolds {
    pub const NOTHING: Self = Self {
        state: 0,
        pulled_at_once: 0,
    };

    pub const UNMEASURED: Self = Self {
        state: u64::MAX,
        pulled_at_once: u64::MAX,
    };

    pub const OF_A_WINDOW_SOURCE: Self = Self {
        state: 0,
        pulled_at_once: SOURCE_READ_BYTES,
    };

    #[must_use]
    pub const fn with_its_pull_kept(self) -> Self {
        Self {
            state: self.state.saturating_add(self.pulled_at_once),
            pulled_at_once: self.pulled_at_once,
        }
    }

    #[must_use]
    pub const fn at_most(self, other: Self) -> Self {
        Self {
            state: if self.state > other.state {
                self.state
            } else {
                other.state
            },
            pulled_at_once: if self.pulled_at_once > other.pulled_at_once {
                self.pulled_at_once
            } else {
                other.pulled_at_once
            },
        }
    }
}

#[must_use]
pub fn most_reading_state_bytes_of(length: u64, source: SourceHolds) -> u64 {
    let most_windows = u64::try_from(MOST_WINDOWS_READ_AGAIN)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let one_window = WINDOW_SPAN_BYTES
        .min(length)
        .saturating_add(source.state)
        .saturating_add(source.pulled_at_once);
    most_windows.saturating_mul(one_window)
}

pub type PullFactory<'o> = Box<dyn Fn() -> Box<dyn Pull + 'o> + 'o>;

pub struct Regenerated<'o> {
    factory: PullFactory<'o>,
    length: u64,
    source: SourceHolds,
    reading: RefCell<Option<Window<'o>>>,
    reading_again: RefCell<Vec<Window<'o>>>,
}

struct Window<'o> {
    source: Box<dyn Pull + 'o>,
    start: u64,
    bytes: Vec<u8>,
    held_back: Vec<u8>,
    held_back_from: usize,
    finished: bool,
}

impl<'o> Regenerated<'o> {
    pub fn new(factory: PullFactory<'o>, length: u64, source: SourceHolds) -> Self {
        let reading = RefCell::new(Some(Window::from_the_start(&factory)));
        Self {
            factory,
            length,
            source,
            reading,
            reading_again: RefCell::new(Vec::new()),
        }
    }
}

impl<'o> Window<'o> {
    fn from_the_start(factory: &PullFactory<'o>) -> Self {
        Self {
            source: factory(),
            start: 0,
            bytes: Vec::new(),
            held_back: Vec::new(),
            held_back_from: 0,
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
        while self.end() < end {
            if !self.step_forward_from_what_is_held_back() {
                if self.finished {
                    break;
                }
                self.pull_into_the_held_back()?;
            }
            self.forget_before(offset);
        }
        let most = usize::try_from(WINDOW_SPAN_BYTES).unwrap_or(usize::MAX);
        if self.bytes.capacity() > most {
            self.bytes.shrink_to(most);
        }
        Ok(())
    }

    fn step_forward_from_what_is_held_back(&mut self) -> bool {
        let left = self
            .held_back
            .get(self.held_back_from..)
            .unwrap_or_default();
        let step = left
            .len()
            .min(usize::try_from(PULLED_AHEAD_KEPT_BYTES).unwrap_or(usize::MAX));
        let Some(stepped) = left.get(..step).filter(|stepped| !stepped.is_empty()) else {
            return false;
        };
        self.bytes.reserve_exact(stepped.len());
        self.bytes.extend_from_slice(stepped);
        self.held_back_from = self.held_back_from.saturating_add(step);
        true
    }

    fn pull_into_the_held_back(&mut self) -> Result<(), InputError> {
        self.held_back.clear();
        self.held_back_from = 0;
        self.held_back
            .shrink_to(usize::try_from(SOURCE_READ_BYTES).unwrap_or(usize::MAX));
        if !self.source.pull(&mut self.held_back)? {
            self.finished = true;
        }
        self.held_back.shrink_to_fit();
        Ok(())
    }
}

impl ObjectBytes for Regenerated<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn start_over(&self) {
        *self.reading.borrow_mut() = Some(Window::from_the_start(&self.factory));
        self.reading_again.borrow_mut().clear();
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut reading = self.reading.borrow_mut();
        let window = reading.get_or_insert_with(|| Window::from_the_start(&self.factory));
        self.read_through(window, offset, into)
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

impl Regenerated<'_> {
    #[cfg(test)]
    pub(crate) fn bytes_held_reading(&self) -> u64 {
        let held = |window: &Window<'_>| {
            u64::try_from(
                window
                    .bytes
                    .capacity()
                    .saturating_add(window.held_back.capacity()),
            )
            .unwrap_or(u64::MAX)
        };
        let reading = self.reading.borrow().as_ref().map_or(0, held);
        let reading_again: u64 = self.reading_again.borrow().iter().map(held).sum();
        reading.saturating_add(reading_again)
    }
}

impl Regenerable for Regenerated<'_> {
    fn release_reading_state(&self) {
        *self.reading.borrow_mut() = None;
        self.reading_again.borrow_mut().clear();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        most_reading_state_bytes_of(self.length, self.source)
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
            Some(_) if windows.len() < MOST_WINDOWS_READ_AGAIN => {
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
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond);
        }
        let mut at = offset;
        for piece in into.chunks_mut(usize::try_from(READ_PIECE_BYTES).unwrap_or(usize::MAX)) {
            let piece_end = at.saturating_add(u64::try_from(piece.len()).unwrap_or(u64::MAX));
            if at < window.start {
                *window = Window::from_the_start(&self.factory);
            }
            window.reach(at, piece_end)?;
            let from = usize::try_from(at.saturating_sub(window.start)).unwrap_or(usize::MAX);
            let to = from.saturating_add(piece.len());
            let Some(held) = window.bytes.get(from..to) else {
                return Err(beyond);
            };
            piece.copy_from_slice(held);
            at = piece_end;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::cell::Cell;
    use std::rc::Rc;

    use debar_platform::input::{InputError, ObjectBytes};

    use super::{Pull, PullFactory, Regenerable, Regenerated, SourceHolds};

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
        Regenerated::new(
            factory,
            u64::try_from(PIECE * PIECES).unwrap(),
            SourceHolds {
                state: 0,
                pulled_at_once: u64::try_from(PIECE).unwrap(),
            },
        )
    }

    #[test]
    fn a_far_read_and_a_rewind_hold_a_bounded_window_not_the_bytes_between() {
        let object = regenerated();
        let far = u64::try_from(PIECE * PIECES - 1).unwrap();
        let most_held = 4 * PIECE;
        let mut byte = [0u8];

        object.read_at(far, &mut byte).unwrap();
        let after_the_far_read = bytes_held_reading(&object);
        object.read_at(1, &mut byte).unwrap();
        object.read_at(far, &mut byte).unwrap();
        let after_a_rewind = bytes_held_reading(&object);

        assert_eq!(byte[0], u8::try_from(far % 256).unwrap());
        assert!(
            after_the_far_read <= most_held && after_a_rewind <= most_held,
            "held {after_the_far_read} bytes after a far read and {after_a_rewind} after a rewind, for {} bytes",
            PIECE * PIECES
        );
    }

    struct AllInOnePull {
        length: usize,
        pulled: bool,
    }

    impl Pull for AllInOnePull {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            if self.pulled {
                return Ok(false);
            }
            self.pulled = true;
            into.extend((0..self.length).map(|at| u8::try_from(at % 251).unwrap()));
            Ok(true)
        }
    }

    #[test]
    fn a_whole_read_through_one_large_pull_holds_no_more_than_its_declared_reading_state() {
        let length = PIECE * 40;
        let factory: PullFactory<'static> = Box::new(move || {
            Box::new(AllInOnePull {
                length,
                pulled: false,
            })
        });
        let object = Regenerated::new(
            factory,
            u64::try_from(length).unwrap(),
            SourceHolds {
                state: 0,
                pulled_at_once: u64::try_from(length).unwrap(),
            },
        );
        let mut whole = vec![0u8; length];

        object.read_at(0, &mut whole).unwrap();
        let after_the_whole_read = bytes_held_reading(&object);
        let mut again = vec![0u8; 3 * PIECE];
        object
            .read_again_at(u64::try_from(length - 3 * PIECE).unwrap(), &mut again)
            .unwrap();
        let after_a_read_again = bytes_held_reading(&object);

        let declared = usize::try_from(object.most_reading_state_bytes()).unwrap();
        assert!(
            whole
                .iter()
                .enumerate()
                .all(|(at, byte)| usize::from(*byte) == at % 251)
        );
        assert_eq!(again.as_slice(), &whole[length - 3 * PIECE..]);
        assert!(
            after_the_whole_read <= declared && after_a_read_again <= declared,
            "held {after_the_whole_read} then {after_a_read_again} bytes, declared {declared}"
        );
    }

    struct LargePulls {
        left: usize,
        pulled: Rc<Cell<usize>>,
    }

    impl Pull for LargePulls {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            if self.left == 0 {
                return Ok(false);
            }
            let step = self.left.min(16 * PIECE);
            let at = into.len();
            into.extend((0..step).map(|offset| u8::try_from((at + offset) % 251).unwrap()));
            self.left -= step;
            self.pulled.set(self.pulled.get() + step);
            Ok(true)
        }
    }

    fn decoded_for_a_page_by_page_read(length: usize) -> (usize, usize) {
        let starts = Rc::new(Cell::new(0));
        let pulled = Rc::new(Cell::new(0));
        let factory: PullFactory<'static> = {
            let starts = Rc::clone(&starts);
            let pulled = Rc::clone(&pulled);
            Box::new(move || {
                starts.set(starts.get() + 1);
                Box::new(LargePulls {
                    left: length,
                    pulled: Rc::clone(&pulled),
                })
            })
        };
        let object = Regenerated::new(
            factory,
            u64::try_from(length).unwrap(),
            SourceHolds {
                state: 0,
                pulled_at_once: u64::try_from(16 * PIECE).unwrap(),
            },
        );
        let mut page = vec![0u8; 16 * 1024];
        for start in (0..length).step_by(page.len()) {
            object
                .read_at(u64::try_from(start).unwrap(), &mut page)
                .unwrap();
        }
        (starts.get(), pulled.get())
    }

    #[test]
    fn a_page_by_page_read_over_large_pulls_decodes_each_byte_once() {
        let length = 64 * PIECE;

        let once = decoded_for_a_page_by_page_read(length);
        let doubled = decoded_for_a_page_by_page_read(2 * length);

        assert_eq!(once, (1, length));
        assert_eq!(doubled, (1, 2 * length));
    }

    fn bytes_held_reading(object: &Regenerated<'_>) -> usize {
        usize::try_from(object.bytes_held_reading()).unwrap()
    }

    #[test]
    fn a_released_object_holds_nothing_read_and_reads_the_same_bytes_again() {
        let object = regenerated();
        let far = u64::try_from(PIECE * PIECES - 1).unwrap();
        let mut byte = [0u8];
        object.read_at(far, &mut byte).unwrap();
        object.read_again_at(far, &mut byte).unwrap();

        object.release_reading_state();
        let after_the_release = bytes_held_reading(&object);
        let mut again = [0u8];
        object.read_again_at(far, &mut again).unwrap();
        let mut read = [0u8];
        object.read_at(far, &mut read).unwrap();

        assert_eq!(after_the_release, 0);
        assert!(object.reading.borrow().is_some());
        assert_eq!((again, read), (byte, byte));
    }
}
