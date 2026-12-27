use std::rc::Rc;

use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::document_at_a_hook_point::ObjectExtracted;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::pdf::ciphers::{Deciphering, Decryption, KeyInUse};
use crate::pdf::document::DocumentBytes;
use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::filter_chain::{
    ChainVerdict, Content, Keeping, Measured, StreamWindow, deciphered_length, measure,
};
use crate::pdf::filters::EndOfTheData;
use crate::pdf::javascript::{ScriptStrings, ScriptsWriter};
use crate::pdf::object_streams::{
    DecodedAgain, FoundObjects, KeptObjectStream, MemberText, ObjectStreamLayout, ObjectStreams,
    object_stream_layout,
};
use crate::pdf::objects::{Filter, Home, Mark, Marks, ObjectTable, PdfObject, StreamBounds};
use crate::pdf::page_text::PageTextOf;
use crate::pdf::reading_by_the_format::{
    ReadByTheReference, ReadingByTheFormat, is_read_by_the_format_too,
};
use crate::pdf::searchable::Searchable;
use crate::pdf::stream_length::{declared_length, stated_length};
use crate::pulled::{Pull, PullFactory, Reading, WindowSource, pull_into};

const CROSS_REFERENCE_STREAM_NAME: &[u8] = b"/XRef";
const BYTES_PAST_ITS_LENGTH_FORGIVEN: u64 = 20;

const DUMPED_FOR: [Mark; 9] = [
    Mark::Contents,
    Mark::Flate,
    Mark::Dct,
    Mark::AsciiHex,
    Mark::Ascii85,
    Mark::EmbeddedFile,
    Mark::JavaScript,
    Mark::OpenAction,
    Mark::LaunchAction,
];

pub enum PageText<'o> {
    NotWanted,
    Wanted(PullFactory<'o>),
}

pub enum Extracted<'o> {
    Nothing,
    Refused,
    Part {
        bytes: ObjectExtracted,
        page_text: PageText<'o>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    EveryPart,
    ThePageTextAlone,
    EveryPartAtAnotherLength { is_a_content_since: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageTextWanted {
    WhereMarkedBeforeExtraction,
    WhereMarkedOnceProgramsRan,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtractedBefore {
    pub marks: Marks,
    pub among: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtractedAs {
    Nothing,
    AStream(StreamBounds),
    ItsScripts,
    TheWholeObject,
}

impl ExtractedAs {
    fn with_marks(marks: Marks, object: &PdfObject) -> Self {
        if !dumped(marks) {
            return Self::Nothing;
        }
        match (object.home, object.stream) {
            (Home::Document, stream) if marks.has(Mark::Stream) => {
                stream.map_or(Self::Nothing, Self::AStream)
            }
            _ if marks.has(Mark::JavaScript) => Self::ItsScripts,
            _ => Self::TheWholeObject,
        }
    }
}

pub struct Extraction<'d, 'o> {
    pub document: &'d DocumentBytes<'o>,
    pub header: u64,
    pub table: &'d mut ObjectTable,
    pub streams: &'d mut ObjectStreams<'o>,
    pub flags: &'d mut DocumentFlags,
    pub decryption: Option<&'d Decryption>,
    pub key: KeyInUse<'d>,
    pub page_text_wanted: PageTextWanted,
    pub still_encrypted: bool,
    pub read_by_the_reference: &'d mut Option<ReadByTheReference>,
    pub by_the_format: &'d mut ReadingByTheFormat<'o>,
}

impl<'o> Extraction<'_, 'o> {
    pub fn extract(
        &mut self,
        index: usize,
        wanted: Wanted,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        let Some(object) = self.table.get(index).cloned() else {
            return Ok(Extracted::Nothing);
        };
        match ExtractedAs::with_marks(object.marks, &object) {
            ExtractedAs::Nothing => Ok(Extracted::Nothing),
            ExtractedAs::AStream(stream) => self.stream(index, &object, stream, wanted, context),
            ExtractedAs::ItsScripts => self.scripts(&object, context),
            ExtractedAs::TheWholeObject => self.whole_object(&object, context),
        }
    }

    pub fn wanted_again(&self, index: usize, before: ExtractedBefore) -> Option<Wanted> {
        let object = self.table.get(index)?;
        let form = ExtractedAs::with_marks(object.marks, object);
        if form == ExtractedAs::Nothing {
            return None;
        }
        if form != ExtractedAs::with_marks(before.marks, object) {
            return Some(Wanted::EveryPart);
        }
        let is_a_content_since =
            object.marks.has(Mark::Contents) && !before.marks.has(Mark::Contents);
        if let ExtractedAs::AStream(stream) = form
            && self.is_of_another_length(index, object, stream, before.among)
        {
            return Some(Wanted::EveryPartAtAnotherLength { is_a_content_since });
        }
        is_a_content_since.then_some(Wanted::ThePageTextAlone)
    }

    fn is_of_another_length(
        &self,
        index: usize,
        object: &PdfObject,
        stream: StreamBounds,
        among: usize,
    ) -> bool {
        let dictionary_length = stream.start.saturating_sub(object.start);
        let Some(stated) = stated_length(self.document, object.start, dictionary_length)
            .filter(|stated| stated.is_held_by_an_object())
        else {
            return false;
        };
        let declared = stated.among(self.table.len(), self.table, index);
        let declared_before = stated.among(among, self.table, index);
        declared != declared_before
            && self.stream_length(object, stream, declared)
                != self.stream_length(object, stream, declared_before)
    }

    fn stream(
        &mut self,
        index: usize,
        object: &PdfObject,
        stream: StreamBounds,
        wanted: Wanted,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        let dictionary_length = stream.start.saturating_sub(object.start);
        let declared = declared_length(
            self.document,
            self.table,
            index,
            object.start,
            dictionary_length,
        );
        let length = self.length_telling_of_a_short_one(object, stream, declared);
        if length == 0 {
            *self.read_by_the_reference = Some(ReadByTheReference::as_empty(stream.start));
            return Ok(Extracted::Nothing);
        }
        let layout = (wanted != Wanted::ThePageTextAlone)
            .then(|| object_stream_layout(self.document, object.start, dictionary_length))
            .flatten();
        let window = StreamWindow::new(self.document.object().clone(), stream.start, length)
            .inflated_with(self.document.kept_inflater());
        let filters = object.filters.in_order();
        let mut keeping = if layout.is_some() {
            Keeping::AnObjectStream(context.keep_auxiliary_content())
        } else {
            Keeping::APart
        };
        let (window, measured) =
            self.deciphered_and_measured(window, object, dictionary_length, &mut keeping, context)?;
        let window = window.resuming_at(measured.retry_points);
        if let Some(needed) = measured.verdict.needed_beyond_the_limit {
            context.charge_noting_any_refusal(needed);
        }
        let filters_applied = object.filters_without_repeated_keys().len();
        let damaged = measured
            .verdict
            .first_filter_damaged
            .is_some_and(|damaged| damaged < filters_applied)
            && !self.still_encrypted;
        if damaged && !is_read_by_the_format_too(context) {
            context.reached_silently(Limit::DamagedStructure);
        }
        *self.read_by_the_reference =
            Some(ReadByTheReference::of(&window, &measured.verdict, damaged));
        let layout = layout.filter(|_| {
            matches!(
                measured.verdict.object_stream,
                Some(Content::Raw | Content::Decoded { .. })
            )
        });
        let wants_page_text = self.may_want_page_text(object);
        Ok(match measured.verdict.scanned {
            Content::Nothing => {
                context.charge_noting_any_refusal(0);
                Extracted::Nothing
            }
            Content::Raw => {
                if let Some(layout) = layout {
                    self.raw_object_stream(index, &window, layout, context)?;
                }
                if context.admit_a_part(length).is_err() {
                    return Ok(Extracted::Nothing);
                }
                Extracted::Part {
                    bytes: ObjectExtracted::WhereItLies {
                        offset: self.header.saturating_add(stream.start),
                        length,
                    },
                    page_text: stored_page_text(&window, wants_page_text),
                }
            }
            Content::Decoded { through, length } => {
                let through_filters = filters.get(..through).unwrap_or_default();
                let Some(layout) = layout else {
                    let kept = if let Some(kept) = measured.kept {
                        Kept::Part(kept)
                    } else {
                        if context.admit_a_part(length).is_err() {
                            return Ok(Extracted::Nothing);
                        }
                        let mut again = window.decoding(through_filters, Reading::Again);
                        kept_from_a_reading_again(again.as_mut(), length, context)?
                    };
                    if context.admit_a_part(length).is_err() {
                        return Ok(Extracted::Nothing);
                    }
                    return Ok(kept_part(kept, wants_page_text, context));
                };
                let decoded = DecodedObjectStream {
                    holder: index,
                    window: &window,
                    through_filters,
                    length,
                    layout,
                };
                self.object_stream_decoded(&decoded, measured.kept, keeping, context)?
                    .map_or(Extracted::Nothing, |kept| {
                        kept_part(kept, wants_page_text, context)
                    })
            }
        })
    }

    fn raw_object_stream(
        &mut self,
        holder: usize,
        window: &StreamWindow<'o>,
        layout: ObjectStreamLayout,
        context: &ModuleContext,
    ) -> Result<(), ModuleError> {
        let mut found = FoundObjects {
            holder,
            table: self.table,
            flags: self.flags,
            document: self.document,
            work: context.work(),
        };
        if window.is_deciphered() {
            let deciphered = deciphered_length(window)?;
            self.streams.add_decoded_again(
                DecodedAgain::new(
                    window.clone(),
                    &[],
                    deciphered,
                    context.regenerated_reading(),
                ),
                layout,
                &mut found,
            )?;
        } else {
            self.streams.add_in_the_document(
                self.document.object(),
                window.offset,
                window.length,
                layout,
                &mut found,
            )?;
        }
        Ok(())
    }

    fn object_stream_decoded(
        &mut self,
        decoded: &DecodedObjectStream<'_, 'o>,
        measured: Option<Rc<dyn ObjectBytes>>,
        keeping: Keeping,
        context: &mut ModuleContext,
    ) -> Result<Option<Kept>, ModuleError> {
        let mut found = FoundObjects {
            holder: decoded.holder,
            table: self.table,
            flags: self.flags,
            document: self.document,
            work: context.work(),
        };
        let kept = match (measured, keeping) {
            (Some(unit), Keeping::AnObjectStream(charge)) => {
                self.streams.add_kept(
                    KeptObjectStream::new(Rc::clone(&unit), charge),
                    decoded.layout,
                    &mut found,
                )?;
                Some(unit)
            }
            (None, measuring) | (Some(_), measuring @ Keeping::APart) => {
                drop(measuring);
                self.streams.add_decoded_again(
                    DecodedAgain::new(
                        decoded.window.clone(),
                        decoded.through_filters,
                        decoded.length,
                        context.regenerated_reading(),
                    ),
                    decoded.layout,
                    &mut found,
                )?;
                None
            }
        };
        if context.admit_a_part(decoded.length).is_err() {
            return Ok(None);
        }
        if let Some(unit) = kept {
            return Ok(Some(Kept::Part(unit)));
        }
        let mut again = decoded
            .window
            .decoding(decoded.through_filters, Reading::Again);
        let part = kept_from_a_reading_again(again.as_mut(), decoded.length, context)?;
        if context.admit_a_part(decoded.length).is_err() {
            return Ok(None);
        }
        Ok(Some(part))
    }

    fn deciphered_and_measured(
        &mut self,
        window: StreamWindow<'o>,
        object: &PdfObject,
        dictionary_length: u64,
        keeping: &mut Keeping,
        context: &ModuleContext,
    ) -> Result<(StreamWindow<'o>, Measured), ModuleError> {
        let filters = object.filters.in_order();
        let window = match stream_deciphering(self.key, self.document, object, dictionary_length) {
            Deciphering::Copied => window,
            Deciphering::Deciphered(cipher) => window.deciphered_with(cipher),
            Deciphering::Refused => {
                let left_encoded = self.key == KeyInUse::Missing && !filters.is_empty();
                return Ok((window, refused_deciphering(left_encoded)));
            }
        };
        let measured = measure(&window, &filters, keeping, context)?;
        self.flags
            .set_every_one_of(damage_told_of(object.marks, &measured.verdict));
        Ok((window, measured))
    }

    fn script_strings(&self, object: &PdfObject) -> ScriptStrings {
        match self.key {
            KeyInUse::NotUsed => ScriptStrings::AsStored,
            KeyInUse::Known(decryption) => {
                ScriptStrings::Decrypted(decryption.of_a_string(object.id))
            }
            KeyInUse::Missing => ScriptStrings::Decrypted(Deciphering::Refused),
        }
    }

    fn may_want_page_text(&self, object: &PdfObject) -> bool {
        self.page_text_wanted == PageTextWanted::WhereMarkedOnceProgramsRan
            || object.marks.has(Mark::Contents)
    }

    fn length_telling_of_a_short_one(
        &mut self,
        object: &PdfObject,
        stream: StreamBounds,
        declared: u64,
    ) -> u64 {
        if states_too_short_a_length(stream, declared) {
            self.flags.set(DocumentFlag::LengthTooShort);
        }
        self.stream_length(object, stream, declared)
    }

    fn stream_length(&self, object: &PdfObject, stream: StreamBounds, declared: u64) -> u64 {
        let mut length = declared.min(stream.size);
        if !object.marks.has(Mark::Flate) && length == 0 {
            length = stream.size;
            let mut last = object.start.saturating_add(stream.size).checked_sub(1);
            if length > 0 {
                match last.and_then(|at| self.document.byte(at)) {
                    Some(b'\n') => {
                        last = last.and_then(|at| at.checked_sub(1));
                        length = length.saturating_sub(1);
                        if length > 0 && last.and_then(|at| self.document.byte(at)) == Some(b'\r') {
                            length = length.saturating_sub(1);
                        }
                    }
                    Some(b'\r') => length = length.saturating_sub(1),
                    _ => {}
                }
            }
        } else if stream.size > length.saturating_add(2) {
            length = stream.size;
        }
        if length == 0 {
            length = stream.size;
        }
        length
    }

    fn scripts(
        &mut self,
        object: &PdfObject,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        let mut production = context.produce()?;
        let most_written = context.most_written_before_admission();
        let work = context.work();
        let strings = self.script_strings(object);
        let mut scripts = ScriptsWriter {
            admitted: &mut |so_far: u64| context.admit(so_far).is_ok(),
            production: production.as_mut(),
            most_written,
            strings: &strings,
            work: &work,
        };
        let length = match object.home {
            Home::Document => scripts.write_from(self.document, object.start, object.size)?,
            Home::ObjectStream(stream) => {
                match self
                    .streams
                    .text_of(stream, object.start, object.size, work.clone())
                {
                    None => 0,
                    Some(MemberText::InTheDocument { offset, length }) => {
                        scripts.write_from(self.document, offset, length)?
                    }
                    Some(MemberText::DecodedAgain(member)) => {
                        let member_length = member.length();
                        let text = DocumentBytes::new(member);
                        let written = scripts.write_from(&text, 0, member_length)?;
                        text.take_failure()?;
                        written
                    }
                    Some(MemberText::Kept(member)) => {
                        let member_length = member.length();
                        let text = DocumentBytes::new(Object::kept(member, work.clone()));
                        let written = scripts.write_from(&text, 0, member_length)?;
                        text.take_failure()?;
                        written
                    }
                }
            }
        };
        self.document.take_failure()?;
        if length == 0 || context.admit_a_part(length).is_err() {
            return Ok(Extracted::Nothing);
        }
        let part = admitted(production.finished(), length, context);
        Ok(kept_part(part, self.may_want_page_text(object), context))
    }

    fn whole_object(
        &mut self,
        object: &PdfObject,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        if context.admit(0).is_err() {
            return Ok(Extracted::Nothing);
        }
        let wants_page_text = self.may_want_page_text(object);
        let Home::ObjectStream(stream) = object.home else {
            let page_text = if wants_page_text {
                page_text_read_again(self.document.object().clone(), object.start, object.size)
            } else {
                PageText::NotWanted
            };
            return Ok(Extracted::Part {
                bytes: ObjectExtracted::WhereItLies {
                    offset: self.header.saturating_add(object.start),
                    length: object.size,
                },
                page_text,
            });
        };
        let part = match self
            .streams
            .text_of(stream, object.start, object.size, context.work())
        {
            None => return Ok(Extracted::Nothing),
            Some(MemberText::DecodedAgain(member)) => {
                let length = member.length();
                let mut copied = WindowSource::new(member, 0, length, Reading::First);
                kept_from_a_reading_again(&mut copied, length, context)?
            }
            Some(MemberText::Kept(member)) => Kept::Part(member),
            Some(MemberText::InTheDocument { offset, length }) => {
                let mut copied = WindowSource::new(
                    self.document.object().clone(),
                    offset,
                    length,
                    Reading::First,
                );
                kept_from_a_reading_again(&mut copied, length, context)?
            }
        };
        Ok(kept_part(part, wants_page_text, context))
    }
}

fn stored_page_text<'o>(window: &StreamWindow<'o>, wanted: bool) -> PageText<'o> {
    if !wanted {
        return PageText::NotWanted;
    }
    let reread = window.clone();
    PageText::Wanted(Box::new(move || {
        Box::new(PageTextOf::new(Box::new(WindowSource::new(
            reread.document.clone(),
            reread.offset,
            reread.length,
            Reading::Again,
        ))))
    }))
}

const fn states_too_short_a_length(stream: StreamBounds, declared: u64) -> bool {
    declared != 0 && stream.size > declared.wrapping_add(BYTES_PAST_ITS_LENGTH_FORGIVEN)
}

fn damage_told_of(marks: Marks, verdict: &ChainVerdict) -> DocumentFlags {
    if marks.any_of(&[Mark::Image, Mark::Truncated]) {
        verdict.damage_met.without(DocumentFlag::AsciiDataDamaged)
    } else {
        verdict.damage_met
    }
}

pub fn dumped(marks: Marks) -> bool {
    if marks.has(Mark::Uri) {
        return false;
    }
    let raw_stream = marks.has(Mark::Stream) && !marks.has(Mark::HasFilters);
    if marks.has(Mark::ForcedExtraction) {
        return true;
    }
    if !raw_stream && !marks.any_of(&DUMPED_FOR) {
        return false;
    }
    !marks.has(Mark::Image) || marks.has(Mark::Dct)
}

fn page_text_read_again(text: Object<'_>, offset: u64, length: u64) -> PageText<'_> {
    PageText::Wanted(Box::new(move || {
        Box::new(PageTextOf::new(Box::new(WindowSource::new(
            text.clone(),
            offset,
            length,
            Reading::Again,
        ))))
    }))
}

enum Kept {
    Part(Rc<dyn ObjectBytes>),
    Refused,
}

fn kept_from_a_pull(
    source: &mut dyn Pull,
    context: &mut ModuleContext,
) -> Result<Kept, ModuleError> {
    let (part, length) = pulled_into_the_store(source, context)?;
    Ok(admitted(part, length, context))
}

fn kept_from_a_reading_again(
    source: &mut dyn Pull,
    measured_length: u64,
    context: &mut ModuleContext,
) -> Result<Kept, ModuleError> {
    let (part, length) = pulled_into_the_store(source, context)?;
    if length != measured_length {
        return Err(ModuleError::Input(InputError::ChangedWhileScanned(
            FileChange::ProducedAgainAtAnotherLength {
                measured: measured_length,
                produced_again: length,
            },
        )));
    }
    Ok(admitted(part, length, context))
}

pub fn stream_deciphering(
    key: KeyInUse<'_>,
    document: &DocumentBytes<'_>,
    object: &PdfObject,
    dictionary_length: u64,
) -> Deciphering {
    let decryption = match key {
        KeyInUse::NotUsed => return Deciphering::Copied,
        KeyInUse::Known(decryption) => Some(decryption),
        KeyInUse::Missing => None,
    };
    let names_a_cross_reference_stream = document
        .find(
            CROSS_REFERENCE_STREAM_NAME,
            object.start,
            object.start.saturating_add(dictionary_length),
        )
        .is_some();
    if object.marks.has(Mark::Crypt) || names_a_cross_reference_stream {
        return Deciphering::Copied;
    }
    decryption.map_or(Deciphering::Refused, |decryption| {
        decryption.of_a_stream(object.id, object.marks.has(Mark::EmbeddedFile))
    })
}

fn pulled_into_the_store(
    source: &mut dyn Pull,
    context: &mut ModuleContext,
) -> Result<(Rc<dyn ObjectBytes>, u64), ModuleError> {
    let mut production = context.produce()?;
    let pulled = pull_into(
        source,
        production.as_mut(),
        context.most_written_before_admission(),
    )?;
    Ok((production.finished(), pulled.length))
}

fn admitted(part: Rc<dyn ObjectBytes>, length: u64, context: &mut ModuleContext) -> Kept {
    if part.length() < length && context.admit_a_part(length).is_err() {
        return Kept::Refused;
    }
    Kept::Part(part)
}

fn kept_part<'o>(part: Kept, wants_page_text: bool, context: &ModuleContext) -> Extracted<'o> {
    let Kept::Part(part) = part else {
        return Extracted::Refused;
    };
    let page_text = if wants_page_text {
        let length = part.length();
        page_text_read_again(Object::kept(Rc::clone(&part), context.work()), 0, length)
    } else {
        PageText::NotWanted
    };
    Extracted::Part {
        bytes: ObjectExtracted::Kept(part),
        page_text,
    }
}

pub enum PageTextBytes {
    NotWanted,
    Refused,
    Kept(Rc<dyn ObjectBytes>),
}

pub fn page_text_bytes(
    page_text: PageText<'_>,
    context: &mut ModuleContext,
) -> Result<PageTextBytes, ModuleError> {
    let PageText::Wanted(factory) = page_text else {
        return Ok(PageTextBytes::NotWanted);
    };
    let mut text = factory();
    Ok(match kept_from_a_pull(text.as_mut(), context)? {
        Kept::Part(part) => PageTextBytes::Kept(part),
        Kept::Refused => PageTextBytes::Refused,
    })
}

struct DecodedObjectStream<'w, 'o> {
    holder: usize,
    window: &'w StreamWindow<'o>,
    through_filters: &'w [Filter],
    length: u64,
    layout: ObjectStreamLayout,
}

fn refused_deciphering(left_encoded: bool) -> Measured {
    Measured {
        verdict: ChainVerdict {
            scanned: Content::Raw,
            object_stream: None,
            needed_beyond_the_limit: None,
            ends: EndOfTheData::Marked,
            first_filter_damaged: left_encoded.then_some(0),
            decoded_from: 0,
            refused_by: None,
            is_refused_before_a_byte: false,
            damage_met: DocumentFlags::default(),
        },
        kept: None,
        retry_points: Vec::new(),
    }
}
