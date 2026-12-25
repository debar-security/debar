use debar_platform::input::InputError;

use crate::context::LzwStreams;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::StreamWindow;
use crate::pdf::objects::{Home, ObjectTable, PdfObject, object_id};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    EndsWhere, Holds, Neighbours, NumberedObjects, ObjectName, ObjectReader, Placed, Ration,
    RationedText, StreamRead, Trailer, WereAllFound, WhatFollows, count_alone_at,
    names_a_root_or_an_encryption, object_beginning_at, rows_laid_out_by, rows_of_the_table_at,
    trailer_at,
};
use crate::pdf::tokens::is_line_end;

const START_OF_THE_CROSS_REFERENCE: &[u8] = b"startxref";
const KEYWORD_OF_A_TRAILER: &[u8] = b"trailer";
const NAME_OF_THE_ROOT: &[u8] = b"/Root";
const START_OF_AN_ESCAPE: u8 = b'#';
const END_WINDOW: u64 = 1024;

pub struct CrossReferences<'d, 'o> {
    document: &'d DocumentBytes<'o>,
    ration: Ration,
}

struct Sought {
    object: ObjectName,
    placed: Option<Placed>,
}

struct RowOfAStream {
    begins_at: Option<u64>,
    bytes: Vec<u8>,
}

struct NoOtherObject;

impl NumberedObjects for NoOtherObject {
    fn each_value(&self, _: u32, _: &mut dyn FnMut(&dyn Searchable, u64)) -> WereAllFound {
        WereAllFound::No
    }

    fn each_count(&self, _: u32, _: &mut dyn FnMut(Option<u64>)) -> WereAllFound {
        WereAllFound::No
    }
}

impl Sought {
    const fn of(object: ObjectName) -> Self {
        Self {
            object,
            placed: None,
        }
    }
}

impl<'d, 'o> CrossReferences<'d, 'o> {
    pub fn of(document: &'d DocumentBytes<'o>) -> Self {
        Self {
            document,
            ration: Ration::for_a_document_of(document.length()),
        }
    }

    const fn text(&self) -> RationedText<'_, DocumentBytes<'o>> {
        RationedText::new(self.document, &self.ration)
    }

    pub fn name_only_the_encryption_at(
        &self,
        handler: u64,
        objects: &ObjectTable,
    ) -> Result<bool, InputError> {
        let Some(start) = self.last_start() else {
            return Ok(false);
        };
        let Some(Trailer {
            encryption: Some(encryption),
            root: Some(root),
            size: Some(size),
            ..
        }) = self.trailer_of_the_section_at(start)
        else {
            return Ok(false);
        };
        if encryption.number.max(root.number) >= size {
            return Ok(false);
        }
        let mut sought = [encryption, root].map(Sought::of);
        if self.every_section_is_read(start, &mut sought)?.is_none() {
            return Ok(false);
        }
        let [the_encryption, the_root] = sought;
        Ok(self.value_of(&the_encryption) == Some(handler)
            && (the_root.placed == Some(Placed::InAnObjectStream)
                || self.value_of(&the_root).is_some())
            && self.no_trailer_names_another(encryption)
            && self.no_object_names_another(encryption, handler, objects)
            && !self.text().refused())
    }

    fn last_start(&self) -> Option<u64> {
        let end = self.document.length();
        let mut last = None;
        let mut from = end.saturating_sub(END_WINDOW);
        while let Some(at) = self.document.find(START_OF_THE_CROSS_REFERENCE, from, end) {
            from = at.saturating_add(Searchable::length(START_OF_THE_CROSS_REFERENCE));
            let begins_a_line = at
                .checked_sub(1)
                .and_then(|before| self.document.byte(before))
                .is_some_and(is_line_end);
            last = begins_a_line.then_some(from);
        }
        count_alone_at(&self.text(), last?)
    }

    fn trailer_of_the_section_at(&self, at: u64) -> Option<Trailer> {
        let text = self.text();
        let trailer = match object_beginning_at(&text, at) {
            Some((_, value)) => value,
            None => rows_of_the_table_at(&text, at, &mut |_, _| {})?,
        };
        trailer_at(&text, trailer)
    }

    fn every_section_is_read(
        &self,
        start: u64,
        sought: &mut [Sought; 2],
    ) -> Result<Option<()>, InputError> {
        let mut next = Some(start);
        while let Some(at) = next {
            let Some(trailer) = self.section_is_read(at, sought)? else {
                return Ok(None);
            };
            if let Some(beside) = trailer.stream_beside
                && self.section_is_read(beside, sought)?.is_none()
            {
                return Ok(None);
            }
            next = trailer.previous;
        }
        Ok(Some(()))
    }

    fn section_is_read(
        &self,
        at: u64,
        sought: &mut [Sought; 2],
    ) -> Result<Option<Trailer>, InputError> {
        let text = self.text();
        let mut placed = [None; 2];
        let trailer = if let Some((_, value)) = object_beginning_at(&text, at) {
            let trailer = trailer_at(&text, value);
            let size = trailer.and_then(|trailer| trailer.size);
            let Some(size) = size else {
                return Ok(None);
            };
            let Some(rows) = self.rows_of_the_stream(value, size, sought)? else {
                return Ok(None);
            };
            placed = rows;
            trailer
        } else {
            let after_the_rows = rows_of_the_table_at(&text, at, &mut |number, row| {
                for (sought, placed) in sought.iter().zip(&mut placed) {
                    if sought.object.number == number {
                        *placed = Some(placed.map_or(row, |_| Placed::Nowhere));
                    }
                }
            });
            after_the_rows.and_then(|at| trailer_at(&text, at))
        };
        for (sought, placed) in sought.iter_mut().zip(placed) {
            sought.placed = sought.placed.or(placed);
        }
        Ok(trailer)
    }

    fn rows_of_the_stream(
        &self,
        value: u64,
        size: u64,
        sought: &[Sought; 2],
    ) -> Result<Option<[Option<Placed>; 2]>, InputError> {
        let text = self.text();
        let Some(layout) = rows_laid_out_by(&text, value) else {
            return Ok(None);
        };
        let Some(length) = layout.length_of_a_row() else {
            return Ok(None);
        };
        let mut in_all = 0u64;
        let mut positions = [None; 2];
        let mut one_is_listed_twice = false;
        let sections = layout.each_section(&text, size, &mut |first, count| {
            for (sought, position) in sought.iter().zip(&mut positions) {
                let within = sought.object.number.checked_sub(first);
                if let Some(within) = within.filter(|within| *within < count) {
                    let at = in_all.saturating_add(within);
                    one_is_listed_twice |= position.replace(at).is_some();
                }
            }
            in_all = in_all.saturating_add(count);
        });
        if sections.is_none() || one_is_listed_twice {
            return Ok(None);
        }
        let mut rows = positions.map(|position| RowOfAStream {
            begins_at: position.map(|row| row.saturating_mul(length)),
            bytes: Vec::new(),
        });
        let decoded = self.decoded_length(value, length, &mut rows)?;
        if decoded.is_none_or(|decoded| decoded < in_all.saturating_mul(length)) {
            return Ok(None);
        }
        Ok(Some(rows.map(|row| {
            row.begins_at.map(|_| layout.row_held_in(&row.bytes))
        })))
    }

    fn decoded_length(
        &self,
        value: u64,
        length_of_a_row: u64,
        rows: &mut [RowOfAStream; 2],
    ) -> Result<Option<u64>, InputError> {
        let Some(read) = self.stream_at(value) else {
            return Ok(None);
        };
        let window = StreamWindow::new(self.document.object().clone(), read.start, read.length)
            .inflated_with(self.document.kept_inflater());
        let Some(mut decoded) = window.decoding_as_the_format_defines(&read.dictionary.filters)
        else {
            return Ok(None);
        };
        let mut length = 0u64;
        let mut fresh = Vec::new();
        while decoded.pull(&mut fresh)? {
            let more = Searchable::length(fresh.as_slice());
            if !self.ration.covers(more) {
                return Ok(None);
            }
            for row in rows.iter_mut() {
                if let Some(begins_at) = row.begins_at {
                    let held = Searchable::length(row.bytes.as_slice());
                    let wanted = begins_at.saturating_add(held);
                    if let Some(from) = wanted.checked_sub(length) {
                        let left = length_of_a_row.saturating_sub(held);
                        Searchable::copy(
                            fresh.as_slice(),
                            from,
                            left.min(more.saturating_sub(from)),
                            &mut row.bytes,
                        );
                    }
                }
            }
            length = length.saturating_add(more);
            fresh.clear();
        }
        Ok(Some(length))
    }

    fn stream_at(&self, value: u64) -> Option<StreamRead> {
        let text = self.text();
        let read = ObjectReader::of(LzwStreams::Decoded).read(
            &text,
            value,
            &Neighbours {
                next_object: Searchable::length(&text),
                numbered: &NoOtherObject,
            },
        );
        let WhatFollows::AStreamReadByEachClaimant(readings) = read.follows else {
            return None;
        };
        let [read] = <[StreamRead; 1]>::try_from(readings).ok()?;
        (read.ends_where == EndsWhere::ItsLengthSays
            && read.dictionary.unsettled.is_none()
            && read.dictionary.holds == Holds::CrossReferences)
            .then_some(read)
    }

    fn value_of(&self, sought: &Sought) -> Option<u64> {
        let Some(Placed::At { offset, generation }) = sought.placed else {
            return None;
        };
        let (name, value) = object_beginning_at(&self.text(), offset)?;
        (name == sought.object && name.generation == generation).then_some(value)
    }

    fn no_trailer_names_another(&self, encryption: ObjectName) -> bool {
        let text = self.text();
        let end = Searchable::length(&text);
        let mut from = 0;
        while let Some(at) = text.find(KEYWORD_OF_A_TRAILER, from, end) {
            from = at.saturating_add(Searchable::length(KEYWORD_OF_A_TRAILER));
            if self.may_name_another(from, encryption) {
                return false;
            }
        }
        true
    }

    fn no_object_names_another(
        &self,
        encryption: ObjectName,
        handler: u64,
        objects: &ObjectTable,
    ) -> bool {
        let text = self.text();
        let id = object_id(encryption.number, encryption.generation);
        let names_another = |object: &PdfObject| {
            let end = object.stream.map_or_else(
                || object.start.saturating_add(object.size),
                |stream| stream.start,
            );
            let may_name_a_root = text.find(NAME_OF_THE_ROOT, object.start, end).is_some()
                || text
                    .find_byte(START_OF_AN_ESCAPE, object.start, end)
                    .is_some();
            (object.id == id && object.start != handler)
                || (may_name_a_root && self.may_name_another(object.start, encryption))
        };
        !objects.is_full()
            && !objects
                .objects()
                .iter()
                .filter(|object| object.home == Home::Document)
                .any(names_another)
    }

    fn may_name_another(&self, at: u64, encryption: ObjectName) -> bool {
        let text = self.text();
        names_a_root_or_an_encryption(&text, at)
            && trailer_at(&text, at).and_then(|trailer| trailer.encryption) != Some(encryption)
    }
}
