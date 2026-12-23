use debar_image::FoundBy;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, PartBytes};
use crate::pdf::ciphers::Deciphering;
use crate::pdf::document::DocumentBytes;
use crate::pdf::extraction::{Extraction, stream_deciphering};
use crate::pdf::filter_chain::{ChainVerdict, Content, StreamWindow, decoded_beyond_the_reference};
use crate::pdf::object_dictionary::{starts_the_end_of_a_stream, stream_after_the_dictionary};
use crate::pdf::object_streams::object_stream_layout;
use crate::pdf::objects::{Mark, PdfObject, StreamBounds};
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::{declared_length, length_as_written};
use crate::pdf::tokens::is_line_end;

const CARRIAGE_RETURN_AND_LINE_FEED: u64 = 2;
const END_STREAM_KEYWORD_BYTES: u64 = 9;

#[derive(Debug, Clone, Copy)]
pub struct MisplacedStream {
    index: usize,
    read_from: u64,
    damaged: bool,
}

impl MisplacedStream {
    pub fn suspected(
        index: usize,
        object: &PdfObject,
        stream: StreamBounds,
        declared: u64,
        context: &ModuleContext,
    ) -> Option<Self> {
        let suspected =
            may_be_misplaced(object, stream, declared) && is_scanned_beyond_the_reference(context);
        suspected.then_some(Self {
            index,
            read_from: stream.start,
            damaged: false,
        })
    }

    pub const fn read_as(
        self,
        window: &StreamWindow<'_>,
        verdict: &ChainVerdict,
        damaged: bool,
    ) -> Self {
        let read_from = match verdict.scanned {
            Content::Decoded { .. } => window.offset.saturating_add(verdict.decoded_from),
            Content::Raw | Content::Nothing => window.offset,
        };
        Self {
            index: self.index,
            read_from,
            damaged,
        }
    }
}

const fn may_be_misplaced(object: &PdfObject, stream: StreamBounds, declared: u64) -> bool {
    object.marks.has(Mark::StreamKeywordInItsDictionary)
        || declared == 0
        || holds_an_end_of_its_own(stream, declared)
}

const fn holds_an_end_of_its_own(stream: StreamBounds, declared: u64) -> bool {
    declared.saturating_sub(stream.size) >= END_STREAM_KEYWORD_BYTES
}

fn is_scanned_beyond_the_reference(context: &ModuleContext) -> bool {
    context.content_the_reference_passes_over_is_scanned()
        && context.work_beyond_the_reference().is_some()
}

struct Found<'o> {
    object: PdfObject,
    window: StreamWindow<'o>,
    holds_more_than_its_data: bool,
}

impl<'o> Extraction<'_, 'o> {
    pub fn read_from_the_right_place(
        &mut self,
        misplaced: MisplacedStream,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            return Ok(None);
        }
        let found = self.stream_after_its_dictionary(misplaced, context);
        let Some(found) = contained_beyond_the_reference(FoundBy::DebarAlone, found, context)?
        else {
            return Ok(None);
        };
        let Some(Found {
            object,
            window,
            holds_more_than_its_data,
        }) = found
        else {
            if misplaced.damaged {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(None);
        };
        if holds_more_than_its_data {
            context.reached_beyond_the_reference(Limit::NotBuilt);
        }
        if object.filters.is_empty() && !window.is_deciphered() {
            return Ok(Some(PartBytes::Window {
                offset: self.header.saturating_add(window.offset),
                length: window.length,
            }));
        }
        let decoded = decoded_beyond_the_reference(&window, &object.filters, context);
        let Some(decoded) = contained_beyond_the_reference(FoundBy::DebarAlone, decoded, context)?
        else {
            return Ok(None);
        };
        if decoded.verdict.needed_beyond_the_limit.is_some() {
            context.reached_beyond_the_reference(Limit::LargestFile);
        }
        let filters_applied = object.filters_without_repeated_keys().len();
        if decoded
            .verdict
            .first_filter_damaged
            .is_some_and(|damaged| damaged < filters_applied)
            && !self.still_encrypted
        {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        Ok(decoded.decoded.map(PartBytes::Kept))
    }

    fn stream_after_its_dictionary(
        &mut self,
        misplaced: MisplacedStream,
        context: &ModuleContext,
    ) -> Result<Option<Found<'o>>, ModuleError> {
        let (Some(object), Some(work)) = (
            self.table.get(misplaced.index).cloned(),
            context.work_beyond_the_reference(),
        ) else {
            return Ok(None);
        };
        let bytes = &*self.read_again.get_or_insert_with(|| {
            let document = self.document.object().clone();
            DocumentBytes::new(document.read_again_and_metered_by(work))
        });
        let Some(bounds) = stream_after_the_dictionary(bytes, object.start, object.size) else {
            bytes.take_failure()?;
            return Ok(None);
        };
        let dictionary_length = bounds.start.saturating_sub(object.start);
        let declared = match declared_length(
            bytes,
            self.table,
            misplaced.index,
            object.start,
            dictionary_length,
        ) {
            0 => length_as_written(bytes, object.start, dictionary_length),
            declared => declared,
        };
        let runs_on = holds_an_end_of_its_own(bounds, declared)
            && ends_a_stream(bytes, bounds.start, declared);
        let length = if runs_on {
            declared
        } else {
            length_without_its_line_end(bytes, bounds, declared)
        };
        let holds_more_than_its_data = object.marks.has(Mark::Contents)
            || object_stream_layout(bytes, object.start, dictionary_length).is_some();
        let deciphering = stream_deciphering(self.decryption, bytes, &object, dictionary_length);
        bytes.take_failure()?;
        if misplaced.read_from == bounds.start && !runs_on {
            return Ok(None);
        }
        let window = StreamWindow::new(bytes.object().clone(), bounds.start, length);
        let window = match deciphering {
            Deciphering::Copied => window,
            Deciphering::Deciphered(cipher) => window.deciphered_with(cipher),
            Deciphering::Refused => return Ok(None),
        };
        Ok(Some(Found {
            object,
            window,
            holds_more_than_its_data,
        }))
    }
}

fn ends_a_stream(bytes: &DocumentBytes<'_>, start: u64, length: u64) -> bool {
    let end = start.saturating_add(length);
    let keyword_by = end.saturating_add(CARRIAGE_RETURN_AND_LINE_FEED);
    (end..=keyword_by)
        .find(|at| !bytes.byte(*at).is_some_and(is_line_end))
        .is_some_and(|at| starts_the_end_of_a_stream(bytes, at))
}

fn length_without_its_line_end(
    bytes: &DocumentBytes<'_>,
    stream: StreamBounds,
    declared: u64,
) -> u64 {
    let end = stream.start.saturating_add(stream.size);
    let ends_a_line = |from: u64| (from..end).all(|at| is_line_end(bytes.byte_or_nul(at)));
    let beside_the_declared = stream.size.checked_sub(declared);
    if declared > 0
        && beside_the_declared.is_some_and(|beside| beside <= CARRIAGE_RETURN_AND_LINE_FEED)
        && ends_a_line(stream.start.saturating_add(declared))
    {
        return declared;
    }
    let line_end = match (
        bytes.byte_or_nul(end.saturating_sub(2)),
        bytes.byte_or_nul(end.saturating_sub(1)),
    ) {
        (b'\r', b'\n') => CARRIAGE_RETURN_AND_LINE_FEED,
        (_, b'\r' | b'\n') => 1,
        _ => 0,
    };
    stream.size.saturating_sub(line_end)
}
