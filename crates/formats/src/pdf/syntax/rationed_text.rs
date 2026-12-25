use std::cell::Cell;

use crate::pdf::searchable::Searchable;

const TIMES_A_DOCUMENT_IS_READ_AGAIN: u64 = 8;
const BYTES_READ_AGAIN_OF_ANY_DOCUMENT: u64 = 1024 * 1024;

pub struct Ration {
    left: Cell<u64>,
    spent: Cell<bool>,
}

impl Ration {
    pub const fn of(bytes: u64) -> Self {
        Self {
            left: Cell::new(bytes),
            spent: Cell::new(false),
        }
    }

    pub const fn for_a_document_of(length: u64) -> Self {
        Self::of(
            length
                .saturating_mul(TIMES_A_DOCUMENT_IS_READ_AGAIN)
                .saturating_add(BYTES_READ_AGAIN_OF_ANY_DOCUMENT),
        )
    }

    pub fn grown_by_a_text_of(&self, length: u64) {
        let more = length.saturating_mul(TIMES_A_DOCUMENT_IS_READ_AGAIN);
        self.left.set(self.left.get().saturating_add(more));
    }

    pub const fn is_spent(&self) -> bool {
        self.spent.get()
    }

    pub fn covers(&self, bytes: u64) -> bool {
        if let Some(left) = self.left.get().checked_sub(bytes) {
            self.left.set(left);
        } else {
            self.left.set(0);
            self.spent.set(true);
        }
        !self.spent.get()
    }
}

pub struct RationedText<'t, T: Searchable + ?Sized> {
    text: &'t T,
    ration: &'t Ration,
}

impl<'t, T: Searchable + ?Sized> RationedText<'t, T> {
    pub const fn new(text: &'t T, ration: &'t Ration) -> Self {
        Self { text, ration }
    }

    fn found_within_the_ration(&self, from: u64, end: u64, found: Option<u64>) -> Option<u64> {
        let searched_to = found.unwrap_or_else(|| end.min(self.text.length()));
        let covered = self.ration.covers(searched_to.saturating_sub(from));
        found.filter(|_| covered)
    }
}

impl<T: Searchable + ?Sized> Searchable for RationedText<'_, T> {
    fn length(&self) -> u64 {
        self.text.length()
    }

    fn byte(&self, at: u64) -> Option<u8> {
        self.ration.covers(1).then(|| self.text.byte(at)).flatten()
    }

    fn find(&self, needle: &[u8], from: u64, end: u64) -> Option<u64> {
        if self.ration.is_spent() {
            return None;
        }
        self.found_within_the_ration(from, end, self.text.find(needle, from, end))
    }

    fn find_byte(&self, byte: u8, from: u64, end: u64) -> Option<u64> {
        if self.ration.is_spent() {
            return None;
        }
        self.found_within_the_ration(from, end, self.text.find_byte(byte, from, end))
    }

    fn copy(&self, from: u64, length: u64, into: &mut Vec<u8>) {
        if !self.ration.is_spent() {
            self.text.copy(from, length, into);
        }
    }

    fn count_an_object_read(&self) {
        self.text.count_an_object_read();
    }

    fn count_bytes_examined(&self, bytes: u64) {
        self.ration.covers(bytes);
        self.text.count_bytes_examined(bytes);
    }

    fn refused(&self) -> bool {
        self.ration.is_spent() || self.text.refused()
    }
}
