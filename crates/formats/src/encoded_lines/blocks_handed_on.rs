use std::cell::{Cell, RefCell};

use debar_image::ObjectKind;

use crate::charged_list::ChargedList;
use crate::encoded_lines::decoding::EncodedLines;
use crate::held_bytes::BoundedMemory;

pub struct BlocksHandedOn {
    of_a_text: ObjectKind,
    blocks: RefCell<ChargedList<EncodedLines>>,
    are_sorted: Cell<bool>,
    each_reading_is_wanted: bool,
}

impl BlocksHandedOn {
    #[must_use]
    pub fn of_a_text(kind: ObjectKind, memory: &BoundedMemory) -> Self {
        Self {
            of_a_text: kind,
            blocks: RefCell::new(ChargedList::within(memory)),
            are_sorted: Cell::new(true),
            each_reading_is_wanted: false,
        }
    }

    #[must_use]
    pub fn with_each_reading_of_a_block(self) -> Self {
        Self {
            each_reading_is_wanted: true,
            ..self
        }
    }

    pub(crate) const fn each_reading_is_wanted(&self) -> bool {
        self.each_reading_is_wanted
    }

    pub(crate) const fn kind_of_the_text(&self) -> ObjectKind {
        self.of_a_text
    }

    pub(crate) fn note(&self, lines: EncodedLines) {
        if self.blocks.borrow_mut().pushed(lines) {
            self.are_sorted.set(false);
        }
    }

    pub(crate) fn hold(&self, lines: &EncodedLines) -> bool {
        let mut blocks = self.blocks.borrow_mut();
        if !self.are_sorted.replace(true) {
            blocks.sort_by_key(|block| block.from);
        }
        let blocks = blocks.as_slice();
        let first = blocks.partition_point(|block| block.from < lines.from);
        blocks
            .get(first..)
            .unwrap_or_default()
            .iter()
            .take_while(|block| block.from == lines.from)
            .any(|block| block == lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lines_read::Decoded;

    fn block(from: u64, decoded: Decoded) -> EncodedLines {
        EncodedLines {
            from,
            to: 100,
            decoded,
            characters_before_each: 0,
        }
    }

    #[test]
    fn a_block_is_known_by_its_lines_and_how_they_are_decoded() {
        let blocks = BlocksHandedOn::of_a_text(ObjectKind::Text, &BoundedMemory::bounded_by(None));
        for from in [30, 10, 20, 10] {
            blocks.note(block(from, Decoded::Base64));
        }
        for from in [10, 20, 30] {
            assert!(blocks.hold(&block(from, Decoded::Base64)), "{from}");
        }
        assert!(!blocks.hold(&block(10, Decoded::Uuencoded)));
        assert!(!blocks.hold(&block(11, Decoded::Base64)));
        blocks.note(block(11, Decoded::Base64));
        assert!(blocks.hold(&block(11, Decoded::Base64)));
    }

    #[test]
    fn a_block_there_is_no_room_to_note_is_not_known() {
        let blocks =
            BlocksHandedOn::of_a_text(ObjectKind::Text, &BoundedMemory::bounded_by(Some(0)));
        blocks.note(block(10, Decoded::Base64));
        assert!(!blocks.hold(&block(10, Decoded::Base64)));
    }
}
