use debar_image::FoundBy;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, PartBytes};
use crate::pdf::ciphers::{Deciphering, Decryption};
use crate::pdf::document::DocumentBytes;
use crate::pdf::extraction::Extraction;
use crate::pdf::filter_chain::{ChainVerdict, Content, StreamWindow, decoded_beyond_the_reference};
use crate::pdf::filters::Decoding;
use crate::pdf::held_by_the_format::{PartByTheFormat, scripts_in};
use crate::pdf::objects::{Filter, Home, Mark, ObjectTable, PdfObject};
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    FilterRead, Holds, Neighbours, ObjectRead, ObjectReader, StreamDictionary, StreamRead,
    Unsettled, WhatFollows, references_of_an_array,
};

const LINE_END_BYTES: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadByTheReference {
    pub start: u64,
    pub length: u64,
    pub refused_by_a_filter: bool,
    pub damaged: bool,
}

impl ReadByTheReference {
    pub fn as_empty(start: u64) -> Self {
        Self {
            start,
            length: 0,
            refused_by_a_filter: false,
            damaged: false,
        }
    }

    pub fn of(window: &StreamWindow<'_>, verdict: &ChainVerdict, damaged: bool) -> Self {
        let from = match verdict.scanned {
            Content::Decoded { .. } => verdict.decoded_from,
            Content::Raw | Content::Nothing => 0,
        };
        Self {
            start: window.offset.saturating_add(from),
            length: window.length.saturating_sub(from),
            refused_by_a_filter: verdict.refused_by.is_some(),
            damaged,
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
    is_a_pages_content: bool,
    read: StreamRead,
    window: StreamWindow<'o>,
}

impl<'o> Extraction<'_, 'o> {
    pub fn read_by_the_format(
        &mut self,
        index: usize,
        by_the_reference: Option<ReadByTheReference>,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let found = self.stream_read_otherwise(index, by_the_reference, context);
        let found = contained_beyond_the_reference(FoundBy::DebarAlone, found, context)?;
        let damage_by_the_reference = by_the_reference.is_some_and(|read| read.damaged);
        let found = match found {
            Some(ReadAgain::Otherwise(found)) => Some(found),
            Some(ReadAgain::TheSame) | None => None,
            Some(ReadAgain::AScript { start, length }) => {
                return self.script_the_reference_missed(index, (start, length), context);
            }
            Some(ReadAgain::Unsettled) => {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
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
        let Some(part) = self.scanned_as_the_format_reads_it(&found, context)? else {
            return Ok(None);
        };
        if found.is_a_pages_content {
            self.keep_for_its_page_text(&part, context);
        }
        if let Some(objects) = found.read.dictionary.objects_held {
            self.keep_for_its_objects(part.clone(), objects, context);
        }
        Ok(Some(part.into()))
    }

    pub fn page_content_by_the_format(
        &mut self,
        index: usize,
        context: &mut ModuleContext,
    ) -> Result<Option<PartByTheFormat>, ModuleError> {
        let mut reader = std::mem::take(&mut self.held.pages_reader);
        let found = self.content_of_a_page(index, &mut reader, context);
        self.held.pages_reader = reader;
        match contained_beyond_the_reference(FoundBy::DebarAlone, found, context)? {
            Some(ContentOfAPage::AStream(found)) => {
                name_what_is_left(&found, context);
                if found.read.dictionary.unsettled == Some(Unsettled::NotBuilt) {
                    return Ok(None);
                }
                self.scanned_as_the_format_reads_it(&found, context)
            }
            Some(ContentOfAPage::Unsettled) => {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
                Ok(None)
            }
            Some(ContentOfAPage::NoStream) | None => Ok(None),
        }
    }

    fn content_of_a_page(
        &mut self,
        index: usize,
        reader: &mut ObjectReader,
        context: &ModuleContext,
    ) -> Result<ContentOfAPage<'o>, ModuleError> {
        let Some(object) = self.table.get(index).cloned() else {
            return Ok(ContentOfAPage::NoStream);
        };
        let Some(read) = self.object_read(index, &object, reader, context)? else {
            return Ok(ContentOfAPage::NoStream);
        };
        match read.follows {
            WhatFollows::Stream(read) if read.length == 0 => Ok(ContentOfAPage::NoStream),
            WhatFollows::Stream(read) => Ok(self
                .stream_by_the_format(&object, read, true)
                .map_or(ContentOfAPage::Unsettled, |found| {
                    ContentOfAPage::AStream(Box::new(found))
                })),
            WhatFollows::Unsettled if object.marks.has(Mark::Stream) => {
                Ok(ContentOfAPage::Unsettled)
            }
            WhatFollows::Unsettled => Ok(ContentOfAPage::NoStream),
            WhatFollows::NoStream => {
                if let Some(bytes) = self.read_again.as_ref() {
                    let end = object.start.saturating_add(object.size);
                    references_of_an_array(bytes, object.start, end, &|id| {
                        self.page_content(id);
                    });
                    bytes.take_failure()?;
                }
                Ok(ContentOfAPage::NoStream)
            }
        }
    }

    fn script_the_reference_missed(
        &self,
        index: usize,
        place: (u64, u64),
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let (Some(object), Some(bytes)) = (self.table.get(index), self.read_again.as_ref()) else {
            return Ok(None);
        };
        scripts_in(bytes, place, &self.script_strings(object), context)
    }

    fn scanned_as_the_format_reads_it(
        &self,
        found: &StreamByTheFormat<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<PartByTheFormat>, ModuleError> {
        let StreamByTheFormat { read, window, .. } = found;
        let decoding = decoding_of(&read.dictionary.filters);
        if decoding.is_empty() && !window.is_deciphered() {
            return Ok(Some(PartByTheFormat::InTheDocument {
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
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        Ok(decoded.decoded.map(PartByTheFormat::Kept))
    }

    fn stream_read_otherwise(
        &mut self,
        index: usize,
        by_the_reference: Option<ReadByTheReference>,
        context: &ModuleContext,
    ) -> Result<ReadAgain<'o>, ModuleError> {
        let Some(object) = self.table.get(index).cloned() else {
            return Ok(ReadAgain::TheSame);
        };
        let mut reader = std::mem::take(self.by_the_format);
        let read = self.object_read(index, &object, &mut reader, context);
        *self.by_the_format = reader;
        let Some(read) = read? else {
            return Ok(ReadAgain::TheSame);
        };
        let read = match read.follows {
            WhatFollows::Stream(read) => read,
            WhatFollows::Unsettled if object.marks.has(Mark::Stream) => {
                return Ok(ReadAgain::Unsettled);
            }
            WhatFollows::NoStream
                if read.names.of_a_script && !object.marks.has(Mark::JavaScript) =>
            {
                return Ok(ReadAgain::AScript {
                    start: object.start,
                    length: read.end.saturating_sub(object.start),
                });
            }
            WhatFollows::Unsettled | WhatFollows::NoStream => return Ok(ReadAgain::TheSame),
        };
        if read.length == 0 || !is_scanned_as_an_object(&read.dictionary, &object) {
            return Ok(ReadAgain::TheSame);
        }
        let differs_by_a_line_end = by_the_reference
            .is_some_and(|reference| holds_all_but_a_line_end_of(&reference, &object, &read));
        let is_no_file =
            object.marks.has(Mark::Contents) || read.dictionary.holds == Holds::SomethingElse;
        if by_the_reference.is_some_and(|reference| agree(&reference, &object, &read))
            || differs_by_a_line_end && is_no_file
        {
            return Ok(ReadAgain::TheSame);
        }
        let is_a_pages_content = object.marks.has(Mark::Contents) && !differs_by_a_line_end;
        Ok(self
            .stream_by_the_format(&object, read, is_a_pages_content)
            .map_or(ReadAgain::Unsettled, |found| {
                ReadAgain::Otherwise(Box::new(found))
            }))
    }

    fn stream_by_the_format(
        &self,
        object: &PdfObject,
        read: StreamRead,
        is_a_pages_content: bool,
    ) -> Option<StreamByTheFormat<'o>> {
        let bytes = self.read_again.as_ref()?;
        let window = StreamWindow::new(bytes.object().clone(), read.start, read.length);
        let window = match deciphering(self.decryption, &read.dictionary, object) {
            Deciphering::Copied => window,
            Deciphering::Deciphered(cipher) => window.deciphered_with(cipher),
            Deciphering::Refused => return None,
        };
        Some(StreamByTheFormat {
            is_a_pages_content,
            read,
            window,
        })
    }

    fn object_read(
        &mut self,
        index: usize,
        object: &PdfObject,
        reader: &mut ObjectReader,
        context: &ModuleContext,
    ) -> Result<Option<ObjectRead>, ModuleError> {
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(None);
        };
        let bytes = &*self.read_again.get_or_insert_with(|| {
            let document = self.document.object().clone();
            self.document
                .read_beside(document.read_again_and_metered_by(work))
        });
        let read = read_object(reader, bytes, self.table, index, object.start);
        bytes.take_failure()?;
        Ok(Some(read))
    }
}

enum ContentOfAPage<'o> {
    AStream(Box<StreamByTheFormat<'o>>),
    NoStream,
    Unsettled,
}

enum ReadAgain<'o> {
    TheSame,
    Otherwise(Box<StreamByTheFormat<'o>>),
    AScript { start: u64, length: u64 },
    Unsettled,
}

fn read_object(
    reader: &mut ObjectReader,
    bytes: &DocumentBytes<'_>,
    table: &ObjectTable,
    index: usize,
    start: u64,
) -> ObjectRead {
    let in_the_document = |index: usize| {
        table
            .get(index)
            .filter(|object| object.home == Home::Document)
    };
    let next_object =
        in_the_document(index.saturating_add(1)).map_or_else(|| bytes.length(), |next| next.start);
    reader.read(
        bytes,
        start,
        &Neighbours {
            next_object,
            object_at: &|id| {
                table
                    .find_last(id)
                    .and_then(in_the_document)
                    .map(|object| object.start)
            },
            counts_held_by: &|id| {
                [table.find_last(id), table.find_from(index, id)]
                    .map(|found| found.and_then(|found| table.get(found)?.value_as_a_length))
            },
        },
    )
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
    let the_same_filters = read.dictionary.unsettled.is_none()
        && filters.iter().all(|read| read.prediction.is_none())
        && filters
            .iter()
            .map(|read| read.filter)
            .eq(object.filters_without_repeated_keys().iter().copied());
    let the_same_length = if filters.is_empty() {
        reference.length == read.length
    } else {
        reference.length.saturating_add(LINE_END_BYTES) >= read.length
    };
    let decoders_differ = filters
        .iter()
        .any(|read| matches!(read.filter, Filter::AsciiHex | Filter::Ascii85));
    let skips_a_line_end = filters
        .first()
        .is_some_and(|read| matches!(read.filter, Filter::Flate | Filter::Lzw));
    let the_same_start = reference.start == read.start
        || skips_a_line_end
            && !reference.refused_by_a_filter
            && !reference.damaged
            && (1..=LINE_END_BYTES).contains(&read.start.saturating_sub(reference.start));
    the_same_start
        && the_same_filters
        && the_same_length
        && (!reference.refused_by_a_filter && !reference.damaged || !decoders_differ)
}

fn holds_all_but_a_line_end_of(
    reference: &ReadByTheReference,
    object: &PdfObject,
    read: &StreamRead,
) -> bool {
    let end = |start: u64, length: u64| start.saturating_add(length);
    object.filters.is_empty()
        && read.dictionary.filters.is_empty()
        && read.dictionary.unsettled.is_none()
        && reference.start <= read.start.saturating_add(LINE_END_BYTES)
        && end(read.start, read.length)
            <= end(reference.start, reference.length).saturating_add(LINE_END_BYTES)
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
    let limit = match dictionary.unsettled {
        Some(Unsettled::Damaged) => Some(Limit::DamagedStructure),
        Some(Unsettled::NotBuilt) => Some(Limit::NotBuilt),
        None => None,
    };
    if let Some(limit) = limit {
        context.reached_beyond_the_reference(limit);
    }
    if found.read.ends_inside_another_object {
        context.reached_beyond_the_reference(Limit::DamagedStructure);
    }
    if dictionary.holds == Holds::Objects && dictionary.objects_held.is_none() {
        context.reached_beyond_the_reference(Limit::DamagedStructure);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::fmt::Write as _;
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

    fn of_pages_naming(contents: usize) -> Vec<u8> {
        let mut header = String::new();
        let mut pages = String::new();
        for content in 0..contents {
            write!(header, "{content} {} ", pages.len()).unwrap();
            write!(pages, "<</Contents {} 0 R>> ", FIRST_CONTENT + content).unwrap();
        }
        format!(
            "<</Desc (a stream)/Type/ObjStm/N {contents}/First {}/Length {}>>\nstream\n{header}{pages}\nendstream",
            header.len(),
            header.len() + pages.len()
        )
        .into_bytes()
    }

    const FIRST_CONTENT: usize = 100_000;

    #[test]
    fn streams_that_all_claim_one_far_end_are_read_in_proportion_to_the_document() {
        const TWICE_WITH_SOME_ROOM: u64 = 3;
        let claiming_one_end = |streams: usize| {
            let unit = "100000 0 obj\n<</Filter/ASCIIHexDecode/Length 0000000000>>\nstream\n28 41 29\nendobj\n";
            let end = unit.len() * streams;
            let mut document = document(&[of_pages_naming(streams)]);
            for stream in 0..streams {
                let data_at = unit.len() * stream + unit.find("28 41").unwrap();
                let length = format!("{:010}", end - data_at);
                let claiming = unit
                    .replace("0000000000", &length)
                    .replace("100000 0", &format!("{} 0", FIRST_CONTENT + stream));
                document.extend_from_slice(claiming.as_bytes());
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
