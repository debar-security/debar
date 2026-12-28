use std::cell::{Cell, RefCell};

use crate::document_at_a_hook_point::{DocumentAtAHookPoint, DocumentObject, NoSuchObject};
use crate::held_bytes::BoundedMemory;
use crate::pdf::document_flags::DocumentFlags;
use crate::pdf::extraction::DECIDE_EXTRACTION;
use crate::pdf::objects::{Marks, ObjectTable, PdfObject};

pub struct DocumentSeenByPrograms {
    table: RefCell<ObjectTable>,
    flags: Cell<DocumentFlags>,
    a_mark_that_decides_extraction_was_changed: Cell<bool>,
    header_at: u32,
    length_from_its_header: u32,
}

impl DocumentSeenByPrograms {
    pub fn without_objects(
        header_at: u64,
        length_from_its_header: u64,
        memory: &BoundedMemory,
    ) -> Self {
        Self {
            table: RefCell::new(ObjectTable::within(memory)),
            flags: Cell::new(DocumentFlags::NONE),
            a_mark_that_decides_extraction_was_changed: Cell::new(false),
            header_at: low_word_of(header_at),
            length_from_its_header: low_word_of(length_from_its_header),
        }
    }

    pub fn exchange_tables(&self, table: &mut ObjectTable) {
        std::mem::swap(&mut *self.table.borrow_mut(), table);
    }

    pub fn show_flags(&self, flags: DocumentFlags) {
        self.flags.set(flags);
    }

    pub const fn a_mark_that_decides_extraction_was_changed(&self) -> bool {
        self.a_mark_that_decides_extraction_was_changed.get()
    }

    pub const fn flags_left(&self) -> DocumentFlags {
        self.flags.get()
    }
}

impl DocumentAtAHookPoint for DocumentSeenByPrograms {
    fn object_count(&self) -> u32 {
        u32::try_from(self.table.borrow().len()).unwrap_or(u32::MAX)
    }

    fn object(&self, index: u32) -> Option<DocumentObject> {
        let index = usize::try_from(index).ok()?;
        self.table.borrow().get(index).map(as_a_program_sees_it)
    }

    fn first_object_with_id(&self, id: u32) -> Option<u32> {
        let first = self.table.borrow().find_from(0, id)?;
        u32::try_from(first).ok()
    }

    fn set_object_flags(&self, index: u32, flags: u32) -> Result<(), NoSuchObject> {
        let index = usize::try_from(index).map_err(|_| NoSuchObject)?;
        let mut table = self.table.borrow_mut();
        let object = table.get_mut(index).ok_or(NoSuchObject)?;
        let marks = Marks::from(flags);
        if marks.differ_on(object.marks, &DECIDE_EXTRACTION) {
            self.a_mark_that_decides_extraction_was_changed.set(true);
        }
        object.marks = marks;
        Ok(())
    }

    fn flags(&self) -> u32 {
        u32::from(self.flags.get())
    }

    fn set_flags(&self, flags: u32) {
        self.flags.set(DocumentFlags::from(flags));
    }

    fn header_at(&self) -> u32 {
        self.header_at
    }

    fn length_from_its_header(&self) -> u32 {
        self.length_from_its_header
    }
}

fn as_a_program_sees_it(object: &PdfObject) -> DocumentObject {
    DocumentObject {
        id: object.id,
        flags: u32::from(object.marks),
        start_as_recorded: low_word_of(object.start),
    }
}

fn low_word_of(place: u64) -> u32 {
    let [first, second, third, fourth, ..] = place.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}
