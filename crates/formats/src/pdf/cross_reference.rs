use debar_platform::input::InputError;

use crate::context::LzwStreams;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::StreamWindow;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    EndsWhere, Holds, Neighbours, NumberedBefore, NumberedObjects, ObjectName, ObjectReader,
    Placed, Ration, RationedText, StreamRead, Trailer, WereAllFound, WhatFollows,
    after_the_white_space_at, count_alone_at, may_name_a_root_or_an_encryption, numbered_before,
    object_beginning_at, rows_laid_out_by, rows_of_the_table_at, trailer_at,
};
use crate::pdf::tokens::is_line_end;
use crate::pulled::Pull;

const START_OF_THE_CROSS_REFERENCE: &[u8] = b"startxref";
const KEYWORD_OF_A_TRAILER: &[u8] = b"trailer";
const KEYWORD_OF_AN_OBJECT: &[u8] = b"obj";
const BEFORE_EVERY_OBJECT: u64 = 0;
const END_WINDOW: u64 = 1024;

pub struct CrossReferences<'d, 'o> {
    document: &'d DocumentBytes<'o>,
    ration: Ration,
}

struct Sought {
    object: ObjectName,
    placed: Option<Placed>,
}

struct RowsRead {
    numbered_below: u64,
    sought: [Sought; 2],
    placed_in_this_section: [Option<Placed>; 2],
}

struct RowsDecoded<'o> {
    decoded: Box<dyn Pull + 'o>,
    fresh: Vec<u8>,
    taken: usize,
}

impl RowsDecoded<'_> {
    fn next_row_of(&mut self, length: u64, ration: &Ration) -> Result<Option<&[u8]>, InputError> {
        let Ok(length) = usize::try_from(length) else {
            return Ok(None);
        };
        while self.fresh.len().saturating_sub(self.taken) < length {
            self.fresh.drain(..self.taken);
            self.taken = 0;
            let held = self.fresh.len();
            let is_pulled = self.decoded.pull(&mut self.fresh)?;
            let more = Searchable::length(self.fresh.as_slice()).saturating_sub(
                Searchable::length(self.fresh.get(..held).unwrap_or_default()),
            );
            if !is_pulled || !ration.covers(more) {
                return Ok(None);
            }
        }
        let from = self.taken;
        self.taken = from.saturating_add(length);
        Ok(self.fresh.get(from..self.taken))
    }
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

    pub fn name_only_the_encryption_at(&self, handler: u64) -> Result<bool, InputError> {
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
        let mut rows = RowsRead {
            numbered_below: size,
            sought: [encryption, root].map(Sought::of),
            placed_in_this_section: [None; 2],
        };
        if self.every_section_is_read(start, &mut rows)?.is_none() {
            return Ok(false);
        }
        let [the_encryption, the_root] = rows.sought;
        Ok(self.value_of(&the_encryption) == Some(handler)
            && (the_root.placed == Some(Placed::InAnObjectStream)
                || self.value_of(&the_root).is_some())
            && self.no_trailer_names_another(encryption)
            && self.no_object_names_another(encryption, handler)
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
            None => rows_of_the_table_at(&text, at, &mut |_, _| Some(()))?,
        };
        trailer_at(&text, trailer)
    }

    fn every_section_is_read(
        &self,
        start: u64,
        rows: &mut RowsRead,
    ) -> Result<Option<()>, InputError> {
        let mut next = Some(start);
        while let Some(at) = next {
            let Some(trailer) = self.section_is_read(at, rows)? else {
                return Ok(None);
            };
            if let Some(beside) = trailer.stream_beside
                && self.section_is_read(beside, rows)?.is_none()
            {
                return Ok(None);
            }
            next = trailer.previous;
        }
        Ok(Some(()))
    }

    fn section_is_read(&self, at: u64, rows: &mut RowsRead) -> Result<Option<Trailer>, InputError> {
        let text = self.text();
        rows.placed_in_this_section = [None; 2];
        let trailer = if let Some((_, value)) = object_beginning_at(&text, at) {
            let trailer = trailer_at(&text, value);
            let size = trailer.and_then(|trailer| trailer.size);
            let Some(size) = size else {
                return Ok(None);
            };
            if self.rows_of_the_stream(value, size, rows)?.is_none() {
                return Ok(None);
            }
            trailer
        } else {
            let after_the_rows = rows_of_the_table_at(&text, at, &mut |number, row| {
                self.row_is_read(number, row, rows)
            });
            after_the_rows.and_then(|at| trailer_at(&text, at))
        };
        for (sought, placed) in rows.sought.iter_mut().zip(rows.placed_in_this_section) {
            sought.placed = sought.placed.or(placed);
        }
        Ok(trailer)
    }

    fn row_is_read(&self, number: u64, row: Placed, rows: &mut RowsRead) -> Option<()> {
        for (sought, placed) in rows.sought.iter().zip(&mut rows.placed_in_this_section) {
            if sought.object.number == number {
                *placed = Some(placed.map_or(row, |_| Placed::Nowhere));
            }
        }
        let leads_to_its_object = match row {
            Placed::At {
                offset: BEFORE_EVERY_OBJECT,
                ..
            }
            | Placed::InAnObjectStream
            | Placed::Nowhere => true,
            Placed::At { offset, generation } => {
                let text = self.text();
                let at = after_the_white_space_at(&text, offset);
                object_beginning_at(&text, at)
                    .is_some_and(|(name, _)| name == ObjectName { number, generation })
            }
        };
        (number < rows.numbered_below && leads_to_its_object).then_some(())
    }

    fn rows_of_the_stream(
        &self,
        value: u64,
        size: u64,
        rows: &mut RowsRead,
    ) -> Result<Option<()>, InputError> {
        let text = self.text();
        let Some((layout, length)) = rows_laid_out_by(&text, value).and_then(|layout| {
            let length = layout.length_of_a_row().filter(|length| *length > 0)?;
            Some((layout, length))
        }) else {
            return Ok(None);
        };
        let Some(mut decoded) = self.decoded_from(value) else {
            return Ok(None);
        };
        let mut failed = None;
        let sections = layout.each_section(&text, size, &mut |first, count| {
            for within in 0..count {
                let row = match decoded.next_row_of(length, &self.ration) {
                    Ok(row) => row?,
                    Err(error) => {
                        failed = Some(error);
                        return None;
                    }
                };
                let number = first.checked_add(within)?;
                self.row_is_read(number, layout.row_held_in(row), rows)?;
            }
            Some(())
        });
        failed.map_or(Ok(sections), Err)
    }

    fn decoded_from(&self, value: u64) -> Option<RowsDecoded<'o>> {
        let read = self.stream_at(value)?;
        let window = StreamWindow::new(self.document.object().clone(), read.start, read.length)
            .inflated_with(self.document.kept_inflater());
        Some(RowsDecoded {
            decoded: window.decoding_as_the_format_defines(&read.dictionary.filters)?,
            fresh: Vec::new(),
            taken: 0,
        })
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

    fn no_object_names_another(&self, encryption: ObjectName, handler: u64) -> bool {
        let text = self.text();
        let end = Searchable::length(&text);
        let mut from = 0;
        while let Some(at) = text.find(KEYWORD_OF_AN_OBJECT, from, end) {
            from = at.saturating_add(Searchable::length(KEYWORD_OF_AN_OBJECT));
            let may_be_the_encryption = match numbered_before(&text, at) {
                NumberedBefore::No => false,
                NumberedBefore::As(number) => number == encryption.number,
                NumberedBefore::MayBehindAComment => true,
            };
            if (may_be_the_encryption && from != handler) || self.may_name_another(from, encryption)
            {
                return false;
            }
        }
        true
    }

    fn may_name_another(&self, at: u64, encryption: ObjectName) -> bool {
        let text = self.text();
        may_name_a_root_or_an_encryption(&text, at)
            && trailer_at(&text, at).and_then(|trailer| trailer.encryption) != Some(encryption)
    }
}
