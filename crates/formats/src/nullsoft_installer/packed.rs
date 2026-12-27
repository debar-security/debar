use debar_platform::input::{InputError, ObjectBytes as _};

use crate::held_bytes::bytes_held_by;
use crate::module::ObjectWindow;
use crate::object::Object;

const FIRST_READ_AT_ONCE: u64 = 512;
const READ_AT_ONCE: u64 = 16 * 1024;

pub struct Packed<'o> {
    object: Object<'o>,
    window: ObjectWindow,
    next: u64,
    pause_at: Option<u64>,
    at_once: u64,
    piece: Vec<u8>,
    used: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoreInput {
    Came,
    PausedBefore,
    NoneLeft,
}

impl<'o> Packed<'o> {
    pub const fn of(object: Object<'o>, window: ObjectWindow, pause_at: Option<u64>) -> Self {
        Self {
            object,
            next: window.offset,
            window,
            pause_at,
            at_once: FIRST_READ_AT_ONCE,
            piece: Vec::new(),
            used: 0,
        }
    }

    pub fn going_on_behind(object: Object<'o>, window: ObjectWindow, taken_already: u64) -> Self {
        Self {
            next: window.offset.saturating_add(taken_already),
            ..Self::of(object, window, None)
        }
    }

    pub const fn object(&self) -> &Object<'o> {
        &self.object
    }

    pub fn unread(&self) -> &[u8] {
        self.piece.get(self.used..).unwrap_or_default()
    }

    pub const fn take(&mut self, count: usize) {
        self.used = self.used.saturating_add(count);
    }

    pub fn bytes_held(&self) -> u64 {
        bytes_held_by(&self.piece)
    }

    pub fn let_what_it_read_go(&mut self) {
        self.piece = Vec::new();
        self.used = 0;
    }

    pub fn taken(&self) -> u64 {
        self.next
            .saturating_sub(self.window.offset)
            .saturating_sub(self.unread().length())
    }

    pub fn more(&mut self) -> Result<MoreInput, InputError> {
        let end = self.window.end();
        let until = self.pause_at.unwrap_or(end).min(end);
        let length = until.saturating_sub(self.next).min(self.at_once);
        if length == 0 {
            return Ok(match self.pause_at.take() {
                Some(_) => MoreInput::PausedBefore,
                None => MoreInput::NoneLeft,
            });
        }
        self.at_once = self.at_once.saturating_mul(2).min(READ_AT_ONCE);
        self.piece.drain(..self.used.min(self.piece.len()));
        self.used = 0;
        let unread = self.piece.len();
        let wanted = usize::try_from(length).unwrap_or(0);
        self.piece.resize(unread.saturating_add(wanted), 0);
        self.object
            .read_at(self.next, self.piece.get_mut(unread..).unwrap_or_default())?;
        self.next = self.next.saturating_add(length);
        Ok(MoreInput::Came)
    }
}
