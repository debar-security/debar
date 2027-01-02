use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};

use crate::accounts::AccountsForItself;
use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;
use crate::pdf::ciphers::{Deciphering, Decryption, Method};
use crate::pdf::crypt_filters::{CryptFilters, NamedCryptFilters, StreamObject};
use crate::pdf::crypt_filters_of_the_format::CryptFiltersOfTheFormat;
use crate::pdf::document_parts::{Opened, facts_told, opened};
use crate::pdf::extraction::{
    CryptFiltersOfAStream, Extracted, Extraction, PageText, PageTextBytes, Wanted, dumped,
    page_text_bytes,
};
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_members::Surroundings;
use crate::pdf::object_streams::object_stream_layout;
use crate::pdf::objects::{Filter, Home, Mark, PdfObject, StreamBounds};
use crate::pdf::objects_by_the_format::{Candidate, ObjectsByTheFormat, RememberedReadings};
use crate::pdf::reading_by_the_format::{ReadByTheReference, ReadingByTheFormat};
use crate::pdf::stages_of_deciphering::{DecipheringOfAnObject, StagesOfAStream};
use crate::pdf::stream_length::stated_length;
use crate::pdf::syntax::{StreamDictionary, StreamRead, WhatFollows};

pub struct PdfDocumentsByTheirCryptFilters;

pub static PDF_DOCUMENTS_BY_THEIR_CRYPT_FILTERS: PdfDocumentsByTheirCryptFilters =
    PdfDocumentsByTheirCryptFilters;

impl FormatModule for PdfDocumentsByTheirCryptFilters {
    fn kinds(&self) -> &[ObjectKind] {
        &[]
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "PDF" }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(ReadingByCryptFilters::Unopened(object)))
    }
}

enum ReadingByCryptFilters<'o> {
    Unopened(Object<'o>),
    Open(Box<DocumentReadAgain<'o>>),
    Ended(Vec<ModuleOutput<'o>>),
}

struct DocumentReadAgain<'o> {
    opened: Opened<'o>,
    named_in_the_encryption: Option<NamedCryptFilters>,
    given_by_crypt_filters: DocumentSigns,
    read_by_the_reference: Option<ReadByTheReference>,
    by_the_format: ReadingByTheFormat<'o>,
    undone_before: RememberedReadings,
    step: Step<'o>,
    page_text: PageText<'o>,
}

enum Step<'o> {
    AsTheReferenceReadsIt { next: usize },
    AsTheFormatDefinesIt(Box<StreamsByTheFormat<'o>>),
    Ended,
}

struct StreamsByTheFormat<'o> {
    objects: ObjectsByTheFormat<'o>,
    of_an_object: ReadingsOfAnObject,
}

#[derive(Default)]
struct ReadingsOfAnObject {
    object: Option<(Candidate, Option<Method>)>,
    waiting: Vec<StreamRead>,
    ways_of_the_last: Vec<StagesOfAStream>,
}

impl ReadingsOfAnObject {
    fn next(&mut self, decryption: Option<&Decryption>) -> Option<(&StreamRead, StagesOfAStream)> {
        let (candidate, method) = self.object.as_ref()?;
        while self.ways_of_the_last.is_empty() {
            self.waiting.pop();
            let read = self.waiting.last()?;
            let deciphering = DecipheringOfAnObject {
                decryption,
                object_id: candidate.object.id,
            };
            self.ways_of_the_last = deciphering.in_each_way(&read.dictionary);
            let scanned_before =
                candidate
                    .by_the_reference
                    .zip(*method)
                    .and_then(|(reference, method)| {
                        deciphering.as_the_reference_did(
                            &candidate.object,
                            &reference,
                            method,
                            read,
                        )
                    });
            let is_scanned_as_stored =
                has_a_crypt_filter(&read.dictionary) && dumped(candidate.object.marks);
            self.ways_of_the_last.retain(|way| {
                let was_scanned = is_scanned_as_stored && way.leaves_it_as_stored();
                !was_scanned && scanned_before.as_ref() != Some(way)
            });
            self.ways_of_the_last.reverse();
        }
        Some((self.waiting.last()?, self.ways_of_the_last.pop()?))
    }
}

impl<'o> PartSource<'o> for ReadingByCryptFilters<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(self, Self::Ended(Vec::new())) {
                Self::Unopened(object) => {
                    let object = object.read_again_and_metered_by(context.work());
                    if let Some(document) = DocumentReadAgain::of(&object, context)? {
                        *self = Self::Open(Box::new(document));
                    }
                }
                Self::Open(mut document) => {
                    if let Some(part) = document.next_part(context)? {
                        *self = Self::Open(document);
                        return Ok(Some(ModuleOutput::Part(part)));
                    }
                    document.name_what_had_no_room(context);
                    *self = Self::Ended(document.facts_given_by_crypt_filters(context));
                }
                Self::Ended(mut left) => {
                    let output = left.pop();
                    *self = Self::Ended(left);
                    return Ok(output);
                }
            }
        }
    }
}

impl<'o> DocumentReadAgain<'o> {
    fn of(object: &Object<'o>, context: &mut ModuleContext) -> Result<Option<Self>, ModuleError> {
        let encryption_wanted = context.records_wanted() || context.facts_wanted();
        let Some(opened) = opened(object, encryption_wanted, context)? else {
            return Ok(None);
        };
        let named_in_the_encryption = opened
            .stated_encryption
            .encryption_read(&opened.document, &opened.table)
            .filter(|encryption| {
                opened.key.is_some() || encryption.makes_a_key_before_it_is_known_to_fit
            })
            .map(|encryption| {
                CryptFilters {
                    encryption_start: encryption.start,
                    encryption_end: encryption.end,
                    are_listed: encryption.lists_crypt_filters,
                }
                .named(&opened.document)
            });
        opened.document.take_failure()?;
        Ok(Some(Self {
            opened,
            named_in_the_encryption,
            given_by_crypt_filters: DocumentSigns::default(),
            read_by_the_reference: None,
            by_the_format: ReadingByTheFormat::default(),
            undone_before: RememberedReadings::within(context.regenerated_reading()),
            step: Step::AsTheReferenceReadsIt { next: 0 },
            page_text: PageText::NotWanted,
        }))
    }

    fn next_part(&mut self, context: &mut ModuleContext) -> Result<Option<Part<'o>>, ModuleError> {
        while !context.scan_stopped() {
            if let Some(limit) = context.no_place_beyond_the_reference() {
                context.reached_beyond_the_reference(limit);
                return Ok(None);
            }
            let page_text = std::mem::replace(&mut self.page_text, PageText::NotWanted);
            let bytes = if matches!(page_text, PageText::Wanted(_)) {
                page_text_read(page_text, context)?
            } else {
                match &mut self.step {
                    Step::AsTheReferenceReadsIt { next } => {
                        let index = *next;
                        *next = next.saturating_add(1);
                        if let Some(object) = self.opened.table.get(index).cloned() {
                            self.read_as_the_reference_does(index, &object, context)?
                        } else {
                            self.step = self.streams_by_the_format(context)?;
                            None
                        }
                    }
                    Step::AsTheFormatDefinesIt(_) => self.read_as_the_format_does(context)?,
                    Step::Ended => return Ok(None),
                }
            };
            if let Some(bytes) = bytes {
                return Ok(Some(Part {
                    bytes,
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::DebarAlone,
                    },
                }));
            }
        }
        Ok(None)
    }

    fn read_as_the_reference_does(
        &mut self,
        index: usize,
        object: &PdfObject,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let method = self.method_named_by(object);
        let crypt_filters = self.crypt_filters_undone(object, method);
        let is_deciphered = matches!(crypt_filters, CryptFiltersOfAStream::Undone(_));
        let is_new_here = is_deciphered
            || object.marks.has(Mark::GivenByACryptFilter)
            || self.its_length_is_given_by_a_crypt_filter(index, object);
        let gives_new_objects = is_new_here || crypt_filters == CryptFiltersOfAStream::PassedOver;
        if !is_new_here && !self.holds_objects(object) {
            return Ok(None);
        }
        self.opened
            .table
            .what_is_found_is_given_by_a_crypt_filter(gives_new_objects);
        let extracted = self.extraction(crypt_filters, gives_new_objects).extract(
            index,
            Wanted::EveryPart,
            context,
        );
        self.opened
            .table
            .what_is_found_is_given_by_a_crypt_filter(false);
        let read = self.read_by_the_reference.take();
        let failure = self.opened.document.take_failure();
        let extracted = failure.map_err(ModuleError::from).and(extracted);
        let extracted = contained_beyond_the_reference(FoundBy::DebarAlone, extracted, context)?;
        if let Some(read) = read.filter(|_| is_deciphered) {
            let _is_scanned_twice_where_not = self.undone_before.remembered(index, read);
        }
        let Some(Extracted::Part { bytes, page_text }) = extracted.filter(|_| is_new_here) else {
            return Ok(None);
        };
        self.page_text = page_text;
        Ok(Some(bytes))
    }

    fn method_named_by(&self, object: &PdfObject) -> Option<Method> {
        let stream = object.stream.filter(|_| object.marks.has(Mark::Crypt))?;
        Some(
            self.named_in_the_encryption
                .as_ref()?
                .method_the_parameters_name(
                    &self.opened.document,
                    StreamObject {
                        start: object.start,
                        dictionary_length: dictionary_length(object, stream),
                        size: object.size,
                    },
                ),
        )
    }

    fn crypt_filters_undone(
        &self,
        object: &PdfObject,
        method: Option<Method>,
    ) -> CryptFiltersOfAStream {
        let Some(method) = method else {
            return CryptFiltersOfAStream::NotUndone;
        };
        if method == Method::Identity {
            return CryptFiltersOfAStream::PassedOver;
        }
        let deciphering = self
            .opened
            .key
            .as_ref()
            .map(|opened| opened.decryption.deciphering(method, object.id));
        match deciphering {
            Some(Deciphering::Deciphered(cipher)) => CryptFiltersOfAStream::Undone(cipher),
            Some(Deciphering::Copied | Deciphering::Refused) | None => {
                CryptFiltersOfAStream::NotUndone
            }
        }
    }

    fn holds_objects(&self, object: &PdfObject) -> bool {
        object.home == Home::Document
            && object.stream.is_some_and(|stream| {
                object_stream_layout(
                    &self.opened.document,
                    object.start,
                    dictionary_length(object, stream),
                )
                .is_some()
            })
    }

    fn its_length_is_given_by_a_crypt_filter(&self, index: usize, object: &PdfObject) -> bool {
        object.stream.is_some_and(|stream| {
            stated_length(
                &self.opened.document,
                object.start,
                dictionary_length(object, stream),
            )
            .and_then(|stated| stated.holder(&self.opened.table, index))
            .is_some_and(|holder| holder.marks.has(Mark::GivenByACryptFilter))
        })
    }

    fn extraction(
        &mut self,
        crypt_filters: CryptFiltersOfAStream,
        gives_new_objects: bool,
    ) -> Extraction<'_, 'o> {
        let still_encrypted = self.still_encrypted();
        Extraction {
            document: &self.opened.document,
            header: self.opened.header,
            table: &mut self.opened.table,
            streams: &mut self.opened.streams,
            signs: if gives_new_objects {
                &mut self.given_by_crypt_filters
            } else {
                &mut self.opened.signs
            },
            decryption: self.opened.key.as_ref().map(|opened| &opened.decryption),
            crypt_filters,
            still_encrypted,
            read_by_the_reference: &mut self.read_by_the_reference,
            by_the_format: &mut self.by_the_format,
        }
    }

    const fn still_encrypted(&self) -> bool {
        self.opened.encrypted && self.opened.key.is_none()
    }

    fn streams_by_the_format(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        if self.still_encrypted() {
            return Ok(Step::Ended);
        }
        let encryption = self.opened.key.as_ref().map(|opened| opened.handler_start);
        let sought = self
            .extraction(CryptFiltersOfAStream::NotUndone, false)
            .objects_sought(context);
        let Some(sought) = contained_beyond_the_reference(FoundBy::DebarAlone, sought, context)?
        else {
            return Ok(Step::Ended);
        };
        let Some(objects) = sought else {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
            return Ok(Step::Ended);
        };
        let document = &self.opened.document;
        let listed = encryption.map_or(CryptFiltersOfTheFormat::NONE, |encryption| {
            CryptFiltersOfTheFormat::listed_in(document, encryption)
        });
        Ok(Step::AsTheFormatDefinesIt(Box::new(StreamsByTheFormat {
            objects: objects.telling_crypt_filters(Rc::new(listed)),
            of_an_object: ReadingsOfAnObject::default(),
        })))
    }

    fn read_as_the_format_does(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let Step::AsTheFormatDefinesIt(streams) = &mut self.step else {
            return Ok(None);
        };
        let decryption = self.opened.key.as_ref().map(|opened| &opened.decryption);
        if let Some((read, stages)) = streams.of_an_object.next(decryption) {
            if !streams.objects.ration_covers(read.length) {
                return Ok(None);
            }
            let bytes = stages.read(streams.objects.text(), self.opened.header, read, context);
            return contained_beyond_the_reference(FoundBy::DebarAlone, bytes, context)
                .map(Option::flatten);
        }
        let candidate =
            streams
                .objects
                .next_object(u64::MAX, &self.opened.table, Some(&self.undone_before));
        let Some(candidate) = candidate.filter(|_| !streams.objects.ration_is_spent()) else {
            if streams.objects.ration_is_spent() {
                context.reached_silently(Limit::DamagedStructure);
            }
            self.step = Step::Ended;
            return Ok(None);
        };
        let read = streams.objects.object_read(
            &candidate.object,
            &Surroundings {
                decryption,
                context,
            },
        );
        let read = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?;
        streams.objects.let_go_of_the_pages_of_members_read();
        let members_read = streams.objects.failure_to_read_members();
        contained_beyond_the_reference(FoundBy::DebarAlone, members_read, context)?;
        let Some(WhatFollows::AStreamReadByEachClaimant(readings)) = read.map(|read| read.follows)
        else {
            return Ok(None);
        };
        let mut waiting = readings;
        waiting.retain(|read| has_a_crypt_filter(&read.dictionary));
        if waiting.is_empty() {
            return Ok(None);
        }
        waiting.extend(waiting.last().cloned());
        let method = candidate
            .by_the_reference
            .and_then(|_| self.method_named_by(&candidate.object));
        if let Step::AsTheFormatDefinesIt(streams) = &mut self.step {
            streams.of_an_object = ReadingsOfAnObject {
                object: Some((candidate, method)),
                waiting,
                ways_of_the_last: Vec::new(),
            };
        }
        Ok(None)
    }

    fn name_what_had_no_room(&self, context: &mut ModuleContext) {
        if self.opened.table.refused_for_memory() || self.opened.streams.refused_for_memory() {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
        }
    }

    fn facts_given_by_crypt_filters(&self, context: &ModuleContext) -> Vec<ModuleOutput<'o>> {
        let marked = |mark: Mark, by_a_crypt_filter: bool| {
            self.opened.table.objects().iter().any(|object| {
                object.marks.has(mark)
                    && object.marks.has(Mark::GivenByACryptFilter) == by_a_crypt_filter
            })
        };
        let (signs, before) = (&self.given_by_crypt_filters, &self.opened.signs);
        let new_signs = DocumentSigns {
            launches_a_program: signs.launches_a_program && !before.launches_a_program,
            opens_with_an_action: signs.opens_with_an_action && !before.opens_with_an_action,
            common_name_escaped: signs.common_name_escaped && !before.common_name_escaped,
        };
        facts_told(
            |mark| marked(mark, true) && !marked(mark, false),
            new_signs,
            context,
        )
        .into_iter()
        .map(ModuleOutput::Fact)
        .collect()
    }
}

fn has_a_crypt_filter(dictionary: &StreamDictionary) -> bool {
    dictionary
        .filters
        .iter()
        .any(|read| read.filter == Filter::Crypt)
}

const fn dictionary_length(object: &PdfObject, stream: StreamBounds) -> u64 {
    stream.start.saturating_sub(object.start)
}

fn page_text_read<'o>(
    page_text: PageText<'o>,
    context: &mut ModuleContext,
) -> Result<Option<PartBytes<'o>>, ModuleError> {
    let bytes = page_text_bytes(page_text, context);
    let bytes = contained_beyond_the_reference(FoundBy::DebarAlone, bytes, context)?;
    Ok(match bytes {
        Some(PageTextBytes::Kept(bytes)) => Some(bytes),
        Some(PageTextBytes::NotWanted | PageTextBytes::Refused) | None => None,
    })
}
