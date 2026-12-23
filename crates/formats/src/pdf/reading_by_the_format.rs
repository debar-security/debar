use std::collections::BTreeSet;

use debar_image::FoundBy;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::pdf::ciphers::{Deciphering, Decryption};
use crate::pdf::document::DocumentBytes;
use crate::pdf::extraction::Extraction;
use crate::pdf::filter_chain::{ChainVerdict, Content, StreamWindow, decoded_beyond_the_reference};
use crate::pdf::filters::Decoding;
use crate::pdf::object_streams::MemberText;
use crate::pdf::objects::{Filter, Home, MOST_OBJECTS, Mark, PdfObject};
use crate::pdf::objects_by_the_format::{LeftUnlessAttached, ObjectsFound};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    Claimants, CrossReferences, EndsWhere, FilterRead, HeadsSearchedFor, Holds, Neighbours,
    NoRoomForTheEntries, NoRoomForTheHeads, ObjectHeads, ObjectReader, StreamDictionary,
    StreamRead, TableAt, Unsettled, WhatFollows, attached_files, table_named_at,
};

const LINE_END_BYTES: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadByTheReference {
    pub first_tried_at: u64,
    pub start: u64,
    pub length: u64,
    pub refused_by_a_filter: bool,
    pub damaged: bool,
    pub inflated: bool,
}

impl ReadByTheReference {
    pub fn as_empty(start: u64) -> Self {
        Self {
            first_tried_at: start,
            start,
            length: 0,
            refused_by_a_filter: false,
            damaged: false,
            inflated: false,
        }
    }

    pub fn of(
        window: &StreamWindow<'_>,
        filters: &[Filter],
        verdict: &ChainVerdict,
        damaged: bool,
    ) -> Self {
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
            inflated: matches!(verdict.scanned, Content::Decoded { .. })
                && filters.contains(&Filter::Flate),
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

struct Candidate {
    object: PdfObject,
    listed: bool,
    attached: Attached,
    by_the_reference: Option<ReadByTheReference>,
}

enum ReadAgain<'o> {
    TheSame,
    OnlyIfAttached,
    Otherwise(Box<StreamByTheFormat<'o>>),
    Unsettled,
}

impl<'o> Extraction<'_, 'o> {
    pub fn read_by_the_format(
        &mut self,
        index: usize,
        by_the_reference: Option<ReadByTheReference>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let Some(object) = self.table.get(index).cloned() else {
            return Ok(None);
        };
        let damage_by_the_reference = by_the_reference.is_some_and(|read| read.damaged);
        if !self.objects_found_by_the_format(context)? {
            if damage_by_the_reference {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(None);
        }
        self.by_the_format
            .remember_the_reference_s_reading(index, &object, by_the_reference);
        let candidate = Candidate {
            listed: self.by_the_format.is_listed(object.start),
            object,
            attached: Attached::NotShown,
            by_the_reference,
        };
        self.candidate_read(&candidate, context)
    }

    pub fn next_object_the_reference_misses(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        while let Some(head) = self.by_the_format.next_head(self.table) {
            let (object, by_the_reference) = self.by_the_format.read_within(&head, self.table);
            let candidate = Candidate {
                object,
                listed: head.listed,
                attached: Attached::NotShown,
                by_the_reference,
            };
            if let Some(part) = self.candidate_read(&candidate, context)? {
                return Ok(Some(part));
            }
        }
        while let Some(left) = self.next_attached_file_left(context)? {
            let candidate = Candidate {
                object: PdfObject::new(left.id, left.start, 0, Home::Document),
                listed: true,
                attached: Attached::Shown,
                by_the_reference: None,
            };
            if let Some(part) = self.candidate_read(&candidate, context)? {
                return Ok(Some(part));
            }
        }
        Ok(None)
    }

    fn next_attached_file_left(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<LeftUnlessAttached>, ModuleError> {
        if self.by_the_format.members_are_still_to_be_read() {
            let read = self.files_attached_by_members(context);
            contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?;
        }
        Ok(self.by_the_format.next_attached_left())
    }

    fn files_attached_by_members(&mut self, context: &ModuleContext) -> Result<(), ModuleError> {
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(());
        };
        for object in self.table.objects() {
            let Home::ObjectStream(stream) = object.home else {
                continue;
            };
            if !object.marks.has(Mark::AttachesAFile) {
                continue;
            }
            let member = self
                .streams
                .text_of(stream, object.start, object.size, work.clone());
            let member = match member {
                None => continue,
                Some(MemberText::InTheDocument { offset, length }) => {
                    self.document.object().window(offset, length)
                }
                Some(MemberText::Kept(kept)) => Some(Object::kept(kept, work.clone())),
                Some(MemberText::DecodedAgain(member)) => Some(member),
            };
            let Some(member) = member else {
                continue;
            };
            let text = DocumentBytes::new(member.read_again_and_metered_by(work.clone()));
            let attached = self.by_the_format.attached_mut();
            attached_files(&text, 0, Searchable::length(&text), &mut |id| {
                attached.insert(id);
            });
            text.take_failure()?;
        }
        Ok(())
    }

    fn objects_found_by_the_format(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        match self.by_the_format.objects {
            ObjectsFound::Heads(_) => return Ok(true),
            ObjectsFound::NoRoom => return Ok(false),
            ObjectsFound::NotYetSought => {}
        }
        let sought = self.heads_of_the_objects(context);
        let found = contained_beyond_the_reference(FoundBy::DebarAlone, sought, context)?;
        self.by_the_format.objects = match found {
            Some(Some(heads)) => ObjectsFound::Heads(heads),
            None => ObjectsFound::NoRoom,
            Some(None) => {
                context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
                ObjectsFound::NoRoom
            }
        };
        Ok(matches!(self.by_the_format.objects, ObjectsFound::Heads(_)))
    }

    fn heads_of_the_objects(
        &mut self,
        context: &ModuleContext,
    ) -> Result<Option<ObjectHeads>, ModuleError> {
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
        let heads = match HeadsSearchedFor::found_in(&text, memory) {
            Ok(searched) => {
                let last_table = searched
                    .last_startxref_ends()
                    .and_then(|ends| table_named_at(&text, ends));
                match cross_references(&text, last_table, self.header, memory, context)? {
                    Ok(tables) => {
                        ObjectHeads::listed_or_searched_for(searched, tables, memory).ok()
                    }
                    Err(NoRoomForTheEntries) => None,
                }
            }
            Err(NoRoomForTheHeads) => None,
        };
        text.take_failure()?;
        self.by_the_format.text = Some(text);
        self.by_the_format.held_within(memory.growing_room());
        Ok(heads)
    }

    fn candidate_read(
        &mut self,
        candidate: &Candidate,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let found = self.stream_read_otherwise(candidate);
        let found = contained_beyond_the_reference(FoundBy::DebarAlone, found, context)?;
        let damage_by_the_reference = candidate.by_the_reference.is_some_and(|read| read.damaged);
        let found = match found {
            Some(ReadAgain::Otherwise(found)) => Some(found),
            Some(ReadAgain::TheSame) | None => None,
            Some(ReadAgain::OnlyIfAttached) => {
                self.by_the_format.leave_unless_attached(&candidate.object);
                None
            }
            Some(ReadAgain::Unsettled) => {
                context.reached_silently(Limit::DamagedStructure);
                None
            }
        };
        let Some(found) = found else {
            if damage_by_the_reference {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(None);
        };
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            if damage_by_the_reference {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(None);
        }
        name_what_is_left(&found, context);
        if found.read.dictionary.unsettled == Some(Unsettled::NotBuilt) {
            return Ok(None);
        }
        let bytes = self.scanned_as_the_format_reads_it(&found, context)?;
        Ok(bytes.map(|bytes| Part {
            bytes,
            role: if found.opened_as_the_reference_reads_it {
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
        &self,
        found: &StreamByTheFormat<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let StreamByTheFormat { read, window, .. } = found;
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
            return Ok(None);
        };
        let verdict = decoded.verdict;
        if verdict.needed_beyond_the_limit.is_some() {
            context.reached_beyond_the_reference(Limit::LargestFile);
        } else if verdict.first_filter_damaged.is_some() || refused_as_text(&verdict, &decoding) {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(decoded.decoded.map(PartBytes::Kept))
    }

    fn stream_read_otherwise(
        &mut self,
        candidate: &Candidate,
    ) -> Result<ReadAgain<'o>, ModuleError> {
        let object = &candidate.object;
        let Some((read, text)) =
            self.by_the_format
                .object_read(object.start, candidate.listed, self.table)
        else {
            return Ok(ReadAgain::TheSame);
        };
        text.take_failure()?;
        let read = match read.follows {
            WhatFollows::Stream(read) => read,
            WhatFollows::CutShort => return Ok(ReadAgain::Unsettled),
            WhatFollows::Unsettled if object.marks.has(Mark::Stream) || candidate.listed => {
                return Ok(ReadAgain::Unsettled);
            }
            WhatFollows::Unsettled | WhatFollows::NoStream => return Ok(ReadAgain::TheSame),
        };
        if read.length == 0 {
            return Ok(ReadAgain::TheSame);
        }
        let attached = candidate.attached == Attached::Shown;
        if !attached && !is_scanned_as_an_object(&read.dictionary, object) {
            return Ok(ReadAgain::OnlyIfAttached);
        }
        let window = StreamWindow::new(text.object().clone(), read.start, read.length);
        let deciphering = deciphering(self.decryption, &read.dictionary, object);
        let by_the_reference = candidate.by_the_reference;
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
            return Ok(if left_as_stored {
                ReadAgain::OnlyIfAttached
            } else {
                ReadAgain::TheSame
            });
        }
        let window = match deciphering {
            Deciphering::Copied => window,
            Deciphering::Deciphered(cipher) => window.deciphered_with(cipher),
            Deciphering::Refused => return Ok(ReadAgain::Unsettled),
        };
        Ok(ReadAgain::Otherwise(Box::new(StreamByTheFormat {
            holds_more_than_its_data: (object.marks.has(Mark::Contents)
                || read.dictionary.holds == Holds::Objects)
                && !held_by_the_reference,
            opened_as_the_reference_reads_it: a_line_end_apart && !left_as_stored,
            read,
            window,
        })))
    }
}

fn cross_references(
    text: &DocumentBytes<'_>,
    last_table: Option<u64>,
    header: u64,
    memory: &BoundedMemory,
    context: &ModuleContext,
) -> Result<Result<CrossReferences, NoRoomForTheEntries>, ModuleError> {
    let mut tables = CrossReferences::of(text, header, memory);
    let mut read = BTreeSet::new();
    let mut waiting: Vec<u64> = last_table.into_iter().collect();
    while let Some(at) = waiting.pop() {
        if read.len() >= MOST_OBJECTS || !read.insert(at) {
            continue;
        }
        let mut table = tables.table_at(text, at);
        if matches!(table, Ok(TableAt::NoTable)) && header > 0 {
            let from_the_file_s_start = at.saturating_sub(header);
            table = tables.table_at(text, from_the_file_s_start);
        }
        let trailer = match table {
            Err(refusal) => return Ok(Err(refusal)),
            Ok(TableAt::NoTable) => continue,
            Ok(TableAt::Table(trailer)) => trailer,
            Ok(TableAt::Stream {
                object_starts,
                trailer,
            }) => {
                if let Some(data) = data_of_a_table(text, object_starts, context)? {
                    let entries = tables.entries_of_a_stream(text, &trailer, &data);
                    data.take_failure()?;
                    if let Err(refusal) = entries {
                        return Ok(Err(refusal));
                    }
                }
                trailer
            }
        };
        let mut before: Vec<u64> = trailer.tables_before().collect();
        before.reverse();
        waiting.append(&mut before);
    }
    text.take_failure()?;
    tables.put_the_latest_first();
    Ok(Ok(tables))
}

fn data_of_a_table<'o>(
    text: &DocumentBytes<'o>,
    object_starts: u64,
    context: &ModuleContext,
) -> Result<Option<DocumentBytes<'o>>, ModuleError> {
    let alone = Neighbours {
        next_object: Searchable::length(text),
        objects_numbered: &|_| Claimants::none(),
        counts_held_by: &|_| [None; 3],
    };
    let read = ObjectReader::default().read(text, object_starts, &alone);
    let WhatFollows::Stream(read) = read.follows else {
        return Ok(None);
    };
    if read.dictionary.unsettled.is_some() {
        return Ok(None);
    }
    let window = StreamWindow::new(text.object().clone(), read.start, read.length);
    let decoding = decoding_of(&read.dictionary.filters);
    let decoded = decoded_beyond_the_reference(&window, &decoding, context)?;
    Ok(decoded
        .decoded
        .map(|data| DocumentBytes::new(Object::kept(data, text.object().work()))))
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

fn agree(reference: &ReadByTheReference, object: &PdfObject, read: &StreamRead) -> bool {
    let filters = &read.dictionary.filters;
    let decoded_whole = !reference.refused_by_a_filter && !reference.damaged;
    let one_of_two_keys_inflates_the_data = read.dictionary.unsettled == Some(Unsettled::Damaged)
        && reference.inflated
        && decoded_whole;
    let the_same_filters = one_of_two_keys_inflates_the_data
        || read.dictionary.unsettled.is_none()
            && filters.iter().all(|read| read.prediction.is_none())
            && filters
                .iter()
                .map(|read| read.filter)
                .eq(object.filters_without_repeated_keys().iter().copied());
    let the_same_length = if filters.is_empty() {
        reference.length == read.length
    } else {
        end_of(reference.start, reference.length).saturating_add(LINE_END_BYTES)
            >= end_of(read.start, read.length)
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
    the_same_start && the_same_filters && the_same_length && (decoded_whole || !decoders_differ)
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
    object: &PdfObject,
) -> Deciphering {
    match decryption {
        Some(decryption) if !dictionary.names_its_own_cipher => {
            decryption.of_a_stream(object.id, dictionary.holds == Holds::AnEmbeddedFile)
        }
        _ => Deciphering::Copied,
    }
}

fn decoding_of(filters: &[FilterRead]) -> Vec<Decoding> {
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

fn name_what_is_left(found: &StreamByTheFormat<'_>, context: &mut ModuleContext) {
    let dictionary = &found.read.dictionary;
    let ends_unsurely = matches!(
        found.read.ends_where,
        EndsWhere::TheReadingWasCut | EndsWhere::MoreDataMayFollow
    );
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
