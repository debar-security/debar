use debar_image::FoundBy;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::pdf::ciphers::{Deciphering, Decryption};
use crate::pdf::extraction::Extraction;
use crate::pdf::filter_chain::{ChainVerdict, Content, StreamWindow, decoded_beyond_the_reference};
use crate::pdf::filters::{Decoding, EndOfTheData};
use crate::pdf::object_members::Surroundings;
use crate::pdf::objects::{Filter, Mark, PdfObject};
use crate::pdf::objects_by_the_format::{Candidate, ObjectsByTheFormat, RememberedReadings};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    EndsWhere, FilterRead, Holds, ObjectHeads, StreamDictionary, StreamRead, Unsettled, WhatFollows,
};

const START_OF_A_DOCUMENT: &[u8] = b"%PDF-";
const LINE_END_BYTES: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadByTheReference {
    pub first_tried_at: u64,
    pub start: u64,
    pub length: u64,
    pub refused_by_a_filter: bool,
    pub damaged: bool,
    pub ends: EndOfTheData,
    pub decoded_whole: bool,
}

impl ReadByTheReference {
    pub fn as_empty(start: u64) -> Self {
        Self {
            first_tried_at: start,
            start,
            length: 0,
            refused_by_a_filter: false,
            damaged: false,
            ends: EndOfTheData::Marked,
            decoded_whole: false,
        }
    }

    pub fn of(window: &StreamWindow<'_>, verdict: &ChainVerdict, damaged: bool) -> Self {
        let from = match verdict.scanned {
            Content::Decoded { .. } => verdict.decoded_from,
            Content::Raw | Content::Nothing => 0,
        };
        Self {
            first_tried_at: window.offset,
            start: window.offset.saturating_add(from),
            length: window.length.saturating_sub(from),
            refused_by_a_filter: verdict.refused_by.is_some(),
            damaged,
            ends: verdict.ends,
            decoded_whole: matches!(verdict.scanned, Content::Decoded { .. })
                && verdict.ends != EndOfTheData::BeforeDataLeftUndecoded
                && verdict.refused_by.is_none()
                && !damaged,
        }
    }
}

fn refused_as_text(verdict: &ChainVerdict, decoding: &[Decoding]) -> bool {
    let refused = verdict.refused_by.and_then(|by| decoding.get(by));
    refused.is_some_and(|decoding| {
        !matches!(
            decoding,
            Decoding::AsTheFormatDefines(Filter::Flate | Filter::Lzw)
        )
    })
}

fn decodable(filters: impl Iterator<Item = Filter>) -> usize {
    filters
        .take_while(|filter| {
            !matches!(
                filter,
                Filter::Dct | Filter::Fax | Filter::Jpx | Filter::Crypt
            )
        })
        .count()
}

pub fn is_read_by_the_format_too(context: &ModuleContext) -> bool {
    context.content_the_reference_passes_over_is_scanned()
        && context.work_beyond_the_reference().is_some()
}

struct StreamByTheFormat<'o> {
    holds_more_than_its_data: bool,
    opened_as_the_reference_reads_it: bool,
    read: StreamRead,
    window: StreamWindow<'o>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attached {
    Shown,
    NotShown,
}

enum ReadAgain<'o> {
    TheSame,
    OnlyIfAttached,
    Otherwise(Box<StreamByTheFormat<'o>>),
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    TheObjectAt(u64),
    TheEnd,
}

enum ObjectsFound<'o> {
    NotYetSought,
    Found(Box<ObjectsByTheFormat<'o>>),
    NotToBeFound,
}

#[derive(Default)]
struct Alternatives<'o> {
    waiting: Vec<StreamByTheFormat<'o>>,
    one_was_decoded_whole: bool,
    one_was_refused_outright: bool,
    the_reference_met_damage: bool,
}

pub struct ReadingByTheFormat<'o> {
    remembered: Option<RememberedReadings>,
    found: ObjectsFound<'o>,
    alternatives: Alternatives<'o>,
}

impl Default for ReadingByTheFormat<'_> {
    fn default() -> Self {
        Self {
            remembered: None,
            found: ObjectsFound::NotYetSought,
            alternatives: Alternatives::default(),
        }
    }
}

impl ReadingByTheFormat<'_> {
    pub fn remember(
        &mut self,
        index: usize,
        read: ReadByTheReference,
        context: &mut ModuleContext,
    ) {
        if self.remembered.is_none() {
            self.remembered = context
                .reading_beyond_the_reference()
                .map(RememberedReadings::within);
        }
        let had_room = self
            .remembered
            .as_mut()
            .is_some_and(|remembered| remembered.remembered(index, read));
        if !had_room {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
            if read.damaged {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
    }

    fn name_what_was_left_out(&self, context: &mut ModuleContext) {
        let not_reached = match &self.found {
            ObjectsFound::Found(objects) => objects.next_in_the_table(),
            ObjectsFound::NotYetSought | ObjectsFound::NotToBeFound => 0,
        };
        let damaged = self
            .remembered
            .as_ref()
            .is_some_and(|remembered| remembered.one_from_was_damaged(not_reached));
        let left_out = matches!(
            &self.found,
            ObjectsFound::Found(objects) if objects.something_was_left_out()
        );
        if damaged || left_out {
            context.reached_silently(Limit::DamagedStructure);
        }
    }
}

impl<'o> Extraction<'_, 'o> {
    pub fn next_part_by_the_format(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if !context.scan_stopped() && self.objects_are_found_by_the_format(context)? {
            loop {
                if let Some(stream) = self.by_the_format.alternatives.waiting.pop() {
                    if let Some(part) = self.part_of(&stream, context)? {
                        return Ok(Some(part));
                    }
                    continue;
                }
                let alternatives = std::mem::take(&mut self.by_the_format.alternatives);
                if alternatives.one_was_refused_outright && !alternatives.one_was_decoded_whole {
                    context.reached_silently(Limit::DamagedStructure);
                }
                if !self.next_object_is_read(until, context)? {
                    break;
                }
            }
        }
        self.by_the_format.name_what_was_left_out(context);
        Ok(None)
    }

    fn next_object_is_read(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let ObjectsFound::Found(objects) = &mut self.by_the_format.found else {
            return Ok(false);
        };
        if objects.ration_is_spent() {
            return Ok(false);
        }
        let end = match until {
            Until::TheObjectAt(start) => start,
            Until::TheEnd => u64::MAX,
        };
        let remembered = self.by_the_format.remembered.as_ref();
        if let Some(candidate) = objects.next_object(end, self.table, remembered) {
            self.object_read_by_the_format(&candidate, Attached::NotShown, context)?;
            return Ok(true);
        }
        if until != Until::TheEnd {
            return Ok(false);
        }
        let attached = objects.next_attached_object(
            self.table,
            remembered,
            &Surroundings {
                decryption: self.decryption,
                context,
            },
        );
        let members_read = objects.failure_to_read_members();
        contained_beyond_the_reference(FoundBy::DebarAlone, members_read, context)?;
        match contained_beyond_the_reference(FoundBy::DebarAlone, attached, context)? {
            Some(Some(candidate)) => {
                self.object_read_by_the_format(&candidate, Attached::Shown, context)?;
                Ok(true)
            }
            Some(None) | None => Ok(false),
        }
    }

    fn objects_are_found_by_the_format(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        match self.by_the_format.found {
            ObjectsFound::Found(_) => return Ok(true),
            ObjectsFound::NotToBeFound => return Ok(false),
            ObjectsFound::NotYetSought => {}
        }
        let sought = self.objects_sought(context);
        let found = contained_beyond_the_reference(FoundBy::DebarAlone, sought, context)?;
        self.by_the_format.found = match found {
            Some(Some(objects)) => ObjectsFound::Found(Box::new(objects)),
            Some(None) => {
                context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
                ObjectsFound::NotToBeFound
            }
            None => ObjectsFound::NotToBeFound,
        };
        Ok(matches!(self.by_the_format.found, ObjectsFound::Found(_)))
    }

    fn objects_sought(
        &self,
        context: &ModuleContext,
    ) -> Result<Option<ObjectsByTheFormat<'o>>, ModuleError> {
        let (Some(work), Some(memory)) = (
            context.work_beyond_the_reference(),
            context.reading_beyond_the_reference(),
        ) else {
            return Ok(None);
        };
        let document = self.document.object().clone();
        let text = self
            .document
            .read_beside(document.read_again_and_metered_by(work));
        let heads = ObjectHeads::found_in(&text, memory);
        text.take_failure()?;
        Ok(heads
            .ok()
            .map(|heads| ObjectsByTheFormat::new(text, self.header, heads, memory)))
    }

    fn object_read_by_the_format(
        &mut self,
        candidate: &Candidate,
        attached: Attached,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let read = self.streams_read_otherwise(candidate, attached, context);
        let read = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?;
        if let ObjectsFound::Found(objects) = &mut self.by_the_format.found {
            let members_read = objects.failure_to_read_members();
            contained_beyond_the_reference(FoundBy::DebarAlone, members_read, context)?;
        }
        let by_the_reference = candidate.by_the_reference;
        let damage_by_the_reference = by_the_reference.is_some_and(|read| read.damaged);
        let mut the_reference_s_stands = read.as_ref().is_none_or(Vec::is_empty);
        let mut alternatives = Alternatives {
            one_was_decoded_whole: by_the_reference.is_some_and(|read| read.decoded_whole),
            the_reference_met_damage: damage_by_the_reference,
            ..Alternatives::default()
        };
        for read in read.into_iter().flatten() {
            match read {
                ReadAgain::Otherwise(stream) => alternatives.waiting.push(*stream),
                ReadAgain::TheSame | ReadAgain::OnlyIfAttached => the_reference_s_stands = true,
                ReadAgain::Unreadable => {
                    context.reached_silently(Limit::DamagedStructure);
                }
            }
        }
        if damage_by_the_reference && the_reference_s_stands {
            context.reached_silently(Limit::DamagedStructure);
        }
        if let Some(limit) = context.no_place_beyond_the_reference()
            && !alternatives.waiting.is_empty()
        {
            context.reached_beyond_the_reference(limit);
            if damage_by_the_reference {
                context.reached_silently(Limit::DamagedStructure);
            }
            alternatives.waiting.clear();
        }
        alternatives.waiting.reverse();
        self.by_the_format.alternatives = alternatives;
        Ok(())
    }

    fn name_damage_met_by_the_reference(&self, context: &mut ModuleContext) {
        if self.by_the_format.alternatives.the_reference_met_damage {
            context.reached_silently(Limit::DamagedStructure);
        }
    }

    fn part_of(
        &mut self,
        stream: &StreamByTheFormat<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            self.name_damage_met_by_the_reference(context);
            return Ok(None);
        }
        name_what_is_left(stream, context);
        if stream.read.dictionary.unsettled == Some(Unsettled::NotBuilt) {
            return Ok(None);
        }
        let ObjectsFound::Found(objects) = &self.by_the_format.found else {
            return Ok(None);
        };
        if !objects.ration_covers(stream.window.length) {
            return Ok(None);
        }
        let bytes = self.scanned_as_the_format_reads_it(stream, context)?;
        Ok(bytes.map(|bytes| Part {
            bytes,
            role: if stream.opened_as_the_reference_reads_it {
                PartRole::OwnBytesOnlyBeyondTheReference
            } else {
                PartRole::Child {
                    kind: None,
                    found_by: FoundBy::DebarAlone,
                }
            },
        }))
    }

    fn scanned_as_the_format_reads_it(
        &mut self,
        stream: &StreamByTheFormat<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let StreamByTheFormat { read, window, .. } = stream;
        let decoding = decoding_of(&read.dictionary.filters);
        if decoding.is_empty() && !window.is_deciphered() {
            return Ok(Some(PartBytes::Window {
                offset: self.header.saturating_add(window.offset),
                length: window.length,
            }));
        }
        let decoded = decoded_beyond_the_reference(window, &decoding, context);
        let Some(decoded) = contained_beyond_the_reference(FoundBy::DebarAlone, decoded, context)?
        else {
            self.name_damage_met_by_the_reference(context);
            return Ok(None);
        };
        let verdict = decoded.verdict;
        let alternatives = &mut self.by_the_format.alternatives;
        if verdict.needed_beyond_the_limit.is_some() {
            context.reached_beyond_the_reference(Limit::LargestFile);
        } else if verdict.first_filter_damaged.is_some() || refused_as_text(&verdict, &decoding) {
            if verdict.refused_by == Some(0) && decoded.decoded.is_none() {
                alternatives.one_was_refused_outright = true;
            } else {
                context.reached_silently(Limit::DamagedStructure);
            }
        } else {
            if data_may_be_left(verdict.ends, read) {
                context.reached_silently(Limit::DamagedStructure);
            }
            alternatives.one_was_decoded_whole |=
                verdict.refused_by.is_none() && is_checked_as_it_decodes(&decoding);
        }
        Ok(decoded.decoded.map(PartBytes::Kept))
    }

    fn streams_read_otherwise(
        &mut self,
        candidate: &Candidate,
        attached: Attached,
        context: &ModuleContext,
    ) -> Result<Vec<ReadAgain<'o>>, ModuleError> {
        let ObjectsFound::Found(objects) = &mut self.by_the_format.found else {
            return Ok(Vec::new());
        };
        let surroundings = Surroundings {
            decryption: self.decryption,
            context,
        };
        let read = objects.object_read(&candidate.object, &surroundings)?;
        let readings = match read.follows {
            WhatFollows::AStreamReadByEachClaimant(readings) => readings,
            WhatFollows::Unsettled if candidate.object.marks.has(Mark::Stream) => {
                return Ok(vec![ReadAgain::Unreadable]);
            }
            WhatFollows::Unsettled | WhatFollows::NoStream => return Ok(Vec::new()),
        };
        let text = objects.text();
        if let [read] = readings.as_slice()
            && attached == Attached::NotShown
            && read.dictionary.filters.is_empty()
            && read.dictionary.unsettled.is_none()
            && self.decryption.is_none()
            && is_scanned_as_an_object(&read.dictionary, &candidate.object)
            && text
                .find(
                    START_OF_A_DOCUMENT,
                    read.start,
                    read.start.saturating_add(START_OF_A_DOCUMENT.length()),
                )
                .is_some()
        {
            objects.is_opened_on_its_own(end_of(read.start, read.length));
        }
        let document = objects.text().object();
        let readings: Vec<ReadAgain<'o>> = readings
            .into_iter()
            .map(|read| {
                let stream = |attached| {
                    read_otherwise(document, read.clone(), candidate, attached, self.decryption)
                };
                match (stream(Attached::NotShown), attached) {
                    (ReadAgain::OnlyIfAttached, Attached::Shown) => stream(Attached::Shown),
                    (_, Attached::Shown) => ReadAgain::TheSame,
                    (read, Attached::NotShown) => read,
                }
            })
            .collect();
        if readings
            .iter()
            .any(|read| matches!(read, ReadAgain::OnlyIfAttached))
        {
            objects.one_is_left_unless_attached();
        }
        Ok(readings)
    }
}

fn read_otherwise<'o>(
    document: &Object<'o>,
    read: StreamRead,
    candidate: &Candidate,
    attached: Attached,
    decryption: Option<&Decryption>,
) -> ReadAgain<'o> {
    let object = &candidate.object;
    if read.length == 0 {
        return ReadAgain::TheSame;
    }
    let attached = attached == Attached::Shown;
    if !attached && !is_scanned_as_an_object(&read.dictionary, object) {
        return ReadAgain::OnlyIfAttached;
    }
    let window = StreamWindow::new(document.clone(), read.start, read.length);
    let deciphering = deciphering(decryption, &read.dictionary, object.id);
    let by_the_reference = candidate
        .by_the_reference
        .filter(|read| !attached || read.decoded_whole);
    let left_as_stored = matches!(deciphering, Deciphering::Deciphered(_))
        && read.dictionary.filters.is_empty()
        && !object.marks.has(Mark::HasFilters);
    let is_a_file = attached || read.dictionary.holds == Holds::AnEmbeddedFile;
    let held_by_the_reference = by_the_reference
        .is_some_and(|reference| holds_all_but_a_line_end_of(&reference, object, &read));
    let a_line_end_apart = held_by_the_reference
        && by_the_reference
            .is_some_and(|reference| starts_alike_and_ends_a_line_end_later(&reference, &read));
    let is_no_file =
        object.marks.has(Mark::Contents) || read.dictionary.holds == Holds::SomethingElse;
    let read_alike = by_the_reference.is_some_and(|reference| agree(&reference, object, &read))
        || held_by_the_reference && is_no_file
        || a_line_end_apart && !is_a_file;
    if read_alike && !(left_as_stored && is_a_file) {
        return if left_as_stored {
            ReadAgain::OnlyIfAttached
        } else {
            ReadAgain::TheSame
        };
    }
    let window = match deciphering {
        Deciphering::Copied => window,
        Deciphering::Deciphered(cipher) => window.deciphered_with(cipher),
        Deciphering::Refused => return ReadAgain::Unreadable,
    };
    ReadAgain::Otherwise(Box::new(StreamByTheFormat {
        holds_more_than_its_data: (object.marks.has(Mark::Contents)
            || read.dictionary.holds == Holds::Objects)
            && !held_by_the_reference,
        opened_as_the_reference_reads_it: a_line_end_apart && !left_as_stored,
        read,
        window,
    }))
}

fn is_scanned_as_an_object(dictionary: &StreamDictionary, object: &PdfObject) -> bool {
    let names = |sought: &[Filter]| {
        dictionary
            .filters
            .iter()
            .any(|read| sought.contains(&read.filter))
    };
    if dictionary.holds == Holds::CrossReferences
        || dictionary.holds == Holds::AnImage && !names(&[Filter::Dct])
    {
        return false;
    }
    dictionary.filters.is_empty()
        || dictionary.holds == Holds::AnEmbeddedFile
        || dictionary.unsettled.is_some()
        || names(&[
            Filter::Flate,
            Filter::AsciiHex,
            Filter::Ascii85,
            Filter::Dct,
        ])
        || object.marks.has(Mark::Contents)
}

fn data_may_be_left(ends: EndOfTheData, read: &StreamRead) -> bool {
    match ends {
        EndOfTheData::Marked => false,
        EndOfTheData::WhereTheInputEnds => read.ends_where != EndsWhere::ItsLengthSays,
        EndOfTheData::BeforeDataLeftUndecoded => true,
    }
}

fn agree(reference: &ReadByTheReference, object: &PdfObject, read: &StreamRead) -> bool {
    let filters = &read.dictionary.filters;
    let decoded_whole = !reference.refused_by_a_filter && !reference.damaged;
    let the_same_filters = read.dictionary.unsettled.is_none()
        && filters.iter().all(|read| read.prediction.is_none())
        && filters
            .iter()
            .map(|read| read.filter)
            .eq(object.filters_without_repeated_keys().iter().copied());
    let ends_itself = filters
        .first()
        .is_some_and(|read| read.filter == Filter::Flate);
    let the_same_length = if filters.is_empty() {
        reference.length == read.length
    } else {
        let reference_ends = end_of(reference.start, reference.length);
        let ends = end_of(read.start, read.length);
        reference_ends.saturating_add(LINE_END_BYTES) >= ends
            && (decoded_whole
                || reference_ends == ends
                || ends_itself && reference_ends <= ends.saturating_add(LINE_END_BYTES))
    };
    let decoders_differ = filters
        .iter()
        .any(|read| matches!(read.filter, Filter::AsciiHex | Filter::Ascii85));
    let skips_a_line_end = filters
        .first()
        .is_some_and(|read| matches!(read.filter, Filter::Flate | Filter::Lzw));
    let the_same_start = reference.start == read.start
        || decoded_whole && reference.first_tried_at == read.start
        || decoded_whole
            && skips_a_line_end
            && (1..=LINE_END_BYTES).contains(&read.start.saturating_sub(reference.start));
    !data_may_be_left(reference.ends, read)
        && the_same_start
        && the_same_filters
        && the_same_length
        && (decoded_whole || !decoders_differ)
}

fn holds_all_but_a_line_end_of(
    reference: &ReadByTheReference,
    object: &PdfObject,
    read: &StreamRead,
) -> bool {
    object.filters.is_empty()
        && read.dictionary.filters.is_empty()
        && read.dictionary.unsettled.is_none()
        && reference.start <= read.start.saturating_add(LINE_END_BYTES)
        && end_of(read.start, read.length)
            <= end_of(reference.start, reference.length).saturating_add(LINE_END_BYTES)
}

const fn starts_alike_and_ends_a_line_end_later(
    reference: &ReadByTheReference,
    read: &StreamRead,
) -> bool {
    reference.start == read.start && reference.length <= read.length.saturating_add(LINE_END_BYTES)
}

const fn end_of(start: u64, length: u64) -> u64 {
    start.saturating_add(length)
}

fn deciphering(
    decryption: Option<&Decryption>,
    dictionary: &StreamDictionary,
    id: u32,
) -> Deciphering {
    match decryption {
        Some(decryption) if !dictionary.names_its_own_cipher => {
            decryption.of_a_stream(id, dictionary.holds == Holds::AnEmbeddedFile)
        }
        _ => Deciphering::Copied,
    }
}

pub fn window_deciphered<'o>(
    window: StreamWindow<'o>,
    decryption: Option<&Decryption>,
    dictionary: &StreamDictionary,
    id: u32,
) -> Option<StreamWindow<'o>> {
    match deciphering(decryption, dictionary, id) {
        Deciphering::Copied => Some(window),
        Deciphering::Deciphered(cipher) => Some(window.deciphered_with(cipher)),
        Deciphering::Refused => None,
    }
}

pub fn decoding_of(filters: &[FilterRead]) -> Vec<Decoding> {
    let decoded = decodable(filters.iter().map(|read| read.filter));
    filters
        .iter()
        .take(decoded)
        .flat_map(|read| {
            [
                Some(Decoding::AsTheFormatDefines(read.filter)),
                read.prediction.map(Decoding::Prediction),
            ]
        })
        .flatten()
        .collect()
}

fn is_checked_as_it_decodes(decoding: &[Decoding]) -> bool {
    decoding.contains(&Decoding::AsTheFormatDefines(Filter::Flate))
}

fn name_what_is_left(found: &StreamByTheFormat<'_>, context: &mut ModuleContext) {
    let dictionary = &found.read.dictionary;
    let ends_unsurely = found.read.ends_where == EndsWhere::MoreDataMayFollow;
    if dictionary.unsettled == Some(Unsettled::Damaged) || ends_unsurely {
        context.reached_silently(Limit::DamagedStructure);
    }
    if dictionary.unsettled == Some(Unsettled::NotBuilt) {
        context.reached_beyond_the_reference(Limit::NotBuilt);
    }
    if found.holds_more_than_its_data {
        context.reached_beyond_the_reference(Limit::NotBuilt);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::io::Write as _;

    use debar_image::{FoundBy, ObjectKind};
    use debar_matching::WorkMeter;

    use crate::byte_store::{ByteStore, ProducedInMemory, Production, StoreError};
    use crate::context::{
        ContextOfTheObject, ModuleContext, ScannedFor, UnprovedExtraContent, WorkBeyondTheReference,
    };
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::Room;
    use crate::module::{ModuleOutput, Part, PartRole, PartSource as _};
    use crate::object::Object;
    use crate::pdf::document_parts::DocumentParts;

    const NATIVE: ScannedFor = ScannedFor::NativeMode;
    const COMPARED: ScannedFor = ScannedFor::AComparisonReport(UnprovedExtraContent::LeftOut);

    struct InMemory;

    impl ByteStore for InMemory {
        fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
            Ok(Box::new(ProducedInMemory::default()))
        }

        fn memory_it_can_give_back(&self) -> u64 {
            0
        }

        fn give_back_memory(&self, _bytes: u64) {}
    }

    struct ExtraWork(WorkMeter);

    impl WorkBeyondTheReference for ExtraWork {
        fn meter(&self) -> WorkMeter {
            self.0.clone()
        }
    }

    struct Read {
        objects: usize,
        extra_objects: usize,
        work: u64,
        extra_work: u64,
    }

    fn read(document: &[u8], scanned_for: ScannedFor) -> Read {
        read_within(document, scanned_for, WorkMeter::unlimited())
    }

    fn read_within(document: &[u8], scanned_for: ScannedFor, extra_work: WorkMeter) -> Read {
        let (work, extra_work) = (WorkMeter::unlimited(), ExtraWork(extra_work));
        let held = ProducedBytesHeld::default();
        let mut context = ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce: 0,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: crate::DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: true,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::Pdf,
                text_normalised_in_pieces_of: None,
            },
            None,
            work.clone(),
            &held,
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
        )
        .reading_beyond_the_reference_within(crate::BoundedMemory::default())
        .keeping_produced_bytes_in(&InMemory)
        .keeping_bytes_beyond_the_reference_in(&InMemory)
        .metering_work_beyond_the_reference_by(&extra_work)
        .scanned_for(scanned_for);
        let mut parts = DocumentParts::Unopened(Object::held(document.to_vec(), work.clone()));
        let mut extra_objects = 0;
        let mut objects = 0;
        while let Some(output) = parts.next(&mut context).unwrap() {
            objects += 1;
            if let ModuleOutput::Part(Part {
                role:
                    PartRole::Child {
                        found_by: FoundBy::DebarAlone,
                        ..
                    },
                ..
            }) = output
            {
                extra_objects += 1;
            }
        }
        Read {
            objects,
            extra_objects,
            work: work.spent(),
            extra_work: extra_work.0.spent(),
        }
    }

    fn document(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut document = b"%PDF-1.7\n".to_vec();
        for (number, object) in (1..).zip(objects) {
            document.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
            document.extend_from_slice(object);
            document.extend_from_slice(b"\nendobj\n");
        }
        document
    }

    fn attached_behind_a_misleading_string() -> Vec<u8> {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![b'a'; 300_000]).unwrap();
        let data = encoder.finish().unwrap();
        [
            format!(
                "<</Desc (a stream)/Filter/FlateDecode/Length {}>>\nstream\n",
                data.len()
            )
            .as_bytes(),
            &data,
            b"\nendstream",
        ]
        .concat()
    }

    #[test]
    fn extra_work_that_is_spent_leaves_what_the_reference_scans() {
        const TOO_LITTLE_TO_DECODE: u64 = 400;
        let last = b"<</Length 4>>\nstream\ndata\nendstream".to_vec();
        let document = document(&[attached_behind_a_misleading_string(), last]);
        let compared = read(&document, COMPARED);
        for units in [0, TOO_LITTLE_TO_DECODE] {
            let native = read_within(&document, NATIVE, WorkMeter::allowing(units));
            assert_eq!(native.objects, compared.objects, "{units}");
        }
    }

    #[test]
    fn reading_a_document_as_the_format_defines_it_is_charged_to_the_extra_work_alone() {
        let document = document(&[attached_behind_a_misleading_string()]);
        let (native, compared) = (read(&document, NATIVE), read(&document, COMPARED));
        assert_eq!((native.extra_objects, compared.extra_objects), (1, 0));
        assert_eq!(native.work, compared.work);
        assert!(native.extra_work > 0);
        assert_eq!(compared.extra_work, 0);
    }

    #[test]
    fn streams_that_all_claim_one_far_end_are_read_in_proportion_to_the_document() {
        const TWICE_WITH_SOME_ROOM: u64 = 3;
        let claiming_one_end = |streams: usize| {
            let unit =
                "1 0 obj\n<</Filter/ASCIIHexDecode/Length 0000000000>>\nstream\n41 42\nendobj\n";
            let end = unit.len() * streams;
            let mut document = b"%PDF-1.7\n".to_vec();
            for stream in 0..streams {
                let data_at = unit.len() * stream + unit.find("41 42").unwrap();
                let length = format!("{:010}", end - data_at);
                document.extend_from_slice(unit.replace("0000000000", &length).as_bytes());
            }
            document.extend_from_slice(b"\nendstream\nendobj\n");
            document
        };
        let [few, many] = [500, 1000].map(|streams| read(&claiming_one_end(streams), NATIVE));
        assert!(
            many.extra_work < TWICE_WITH_SOME_ROOM * few.extra_work,
            "{} then {}",
            few.extra_work,
            many.extra_work
        );
    }
}
