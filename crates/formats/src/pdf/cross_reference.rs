use debar_platform::input::InputError;

use crate::context::LzwStreams;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::StreamWindow;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    EndsWhere, Holds, Neighbours, NumberedObjects, ObjectName, ObjectReader, PlaceOfARow, Ration,
    RationedText, Row, RowsOfAStream, StreamRead, Trailer, WereAllFound, WhatFollows,
    count_held_at, object_beginning_at, row_of_a_table, rows_laid_out_by, trailer_after_a_table,
    trailer_at,
};

const START_OF_THE_CROSS_REFERENCE: &[u8] = b"startxref";
const END_WINDOW: u64 = 2048;

pub struct CrossReferences<'d, 'o> {
    document: &'d DocumentBytes<'o>,
    ration: Ration,
}

struct Section {
    trailer: Trailer,
    rows: Rows,
}

enum Rows {
    OfATable { at: u64 },
    OfAStream { layout: RowsOfAStream, start: u64 },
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

    pub fn name_the_encryption_at(&self, handler: u64) -> Result<bool, InputError> {
        let Some(mut section) = self.last_section() else {
            return Ok(false);
        };
        let Some(encryption) = section.trailer.encryption else {
            return Ok(false);
        };
        loop {
            match self.row_of(encryption, &section)? {
                Row::At { offset, generation } => {
                    let object = object_beginning_at(&self.text(), offset);
                    return Ok(generation == encryption.generation
                        && object == Some((encryption, handler)));
                }
                Row::NoPlace => return Ok(false),
                Row::NotListed => {}
            }
            let previous = section
                .trailer
                .previous
                .filter(|_| !section.trailer.refers_to_a_stream_too)
                .and_then(|at| self.section_at(at));
            let Some(previous) = previous else {
                return Ok(false);
            };
            section = previous;
        }
    }

    fn last_section(&self) -> Option<Section> {
        let end = self.document.length();
        let mut last = None;
        let mut from = end.saturating_sub(END_WINDOW);
        while let Some(at) = self.document.find(START_OF_THE_CROSS_REFERENCE, from, end) {
            from = at.saturating_add(Searchable::length(START_OF_THE_CROSS_REFERENCE));
            last = Some(from);
        }
        self.section_at(count_held_at(&self.text(), last?)?)
    }

    fn section_at(&self, at: u64) -> Option<Section> {
        let text = self.text();
        if let Some((_, start)) = object_beginning_at(&text, at) {
            return Some(Section {
                trailer: trailer_at(&text, start)?,
                rows: Rows::OfAStream {
                    layout: rows_laid_out_by(&text, start)?,
                    start,
                },
            });
        }
        Some(Section {
            trailer: trailer_after_a_table(&text, at)?,
            rows: Rows::OfATable { at },
        })
    }

    fn row_of(&self, object: ObjectName, section: &Section) -> Result<Row, InputError> {
        let text = self.text();
        match &section.rows {
            Rows::OfATable { at } => Ok(row_of_a_table(&text, *at, object.number)),
            Rows::OfAStream { layout, start } => match layout.place_of(&text, object.number) {
                PlaceOfARow::NotListed => Ok(Row::NotListed),
                PlaceOfARow::Unsettled => Ok(Row::NoPlace),
                PlaceOfARow::At(at) => {
                    let row = self.row_decoded(*start, at, layout.length_of_a_row())?;
                    Ok(row.map_or(Row::NoPlace, |row| layout.row_held_in(&row)))
                }
            },
        }
    }

    fn row_decoded(
        &self,
        start: u64,
        at: u64,
        length: usize,
    ) -> Result<Option<Vec<u8>>, InputError> {
        let Some(read) = self.stream_at(start) else {
            return Ok(None);
        };
        let window = StreamWindow::new(self.document.object().clone(), read.start, read.length)
            .inflated_with(self.document.kept_inflater());
        let Some(mut decoded) = window.decoding_as_the_format_defines(&read.dictionary.filters)
        else {
            return Ok(None);
        };
        let mut row = Vec::new();
        let mut before_the_row = at;
        while decoded.pull(&mut row)? {
            if !self.ration.covers(Searchable::length(row.as_slice())) {
                return Ok(None);
            }
            let passed = usize::try_from(before_the_row)
                .unwrap_or(usize::MAX)
                .min(row.len());
            row.drain(..passed);
            before_the_row =
                before_the_row.saturating_sub(u64::try_from(passed).unwrap_or(u64::MAX));
            if before_the_row == 0 && row.len() >= length {
                row.truncate(length);
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    fn stream_at(&self, start: u64) -> Option<StreamRead> {
        let text = self.text();
        let read = ObjectReader::of(LzwStreams::Decoded).read(
            &text,
            start,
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
}
