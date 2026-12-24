mod active_mime;
mod base64_text;
mod content;
mod inflating;
mod readings;
mod walk;

use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AccountsForItself, DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::{StoreError, released_unfinished};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::facts::LeftByASwitch;
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes,
    PartRole, PartSource, Stage,
};
use crate::object::Object;
use crate::xml::characters::Encoding;
use crate::xml::strict::prolog::{DECLARATION_READ, DeclaredCharacters, declaration_in};
use crate::xml::text::{Asides, Markup, TextOfAnElement};
use crate::xml::transcoded::{CharactersToTranscode, transcode};
use crate::xml_documents::active_mime::{is_active_mime, unpack_into};
use crate::xml_documents::base64_text::ReadingOfTheReference;
use crate::xml_documents::content::{Content, DeclaredEncoding};
use crate::xml_documents::inflating::InflatingEnd;
use crate::xml_documents::readings::{
    Coding, FEWEST_DIGITS_OF_CONTENT_NOT_SAID_TO_BE_BASE64, Source, Surveyed,
};
use crate::xml_documents::walk::{Found, Run, Walk};

const UNITS_FOR_WHAT_WAS_FOUND: u64 = 20;
const START_OF_A_PDF_SOUGHT_WITHIN: u64 = 1028;
const START_OF_A_PDF: &[u8; 5] = b"%PDF-";
const DIGITS_FOR_ONE_THAT_IS_NONE: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    WordAndExcel,
    Hangul,
    DataPackage,
}

pub struct XmlDocuments {
    language: Language,
    kinds: &'static [ObjectKind],
    switch: FeatureSwitch,
}

pub static WORD_XML_DOCUMENTS: XmlDocuments = XmlDocuments {
    language: Language::WordAndExcel,
    kinds: &[ObjectKind::XmlWord],
    switch: FeatureSwitch {
        feature: EngineFeature::DocumentMsXml,
        left_unopened_when_off: word_document_left_unopened,
    },
};

pub static EXCEL_XML_DOCUMENTS: XmlDocuments = XmlDocuments {
    language: Language::WordAndExcel,
    kinds: &[ObjectKind::XmlSpreadsheet],
    switch: FeatureSwitch {
        feature: EngineFeature::DocumentMsXml,
        left_unopened_when_off: excel_document_left_unopened,
    },
};

pub static HANGUL_XML_DOCUMENTS: XmlDocuments = XmlDocuments {
    language: Language::Hangul,
    kinds: &[ObjectKind::XmlHangul],
    switch: FeatureSwitch {
        feature: EngineFeature::DocumentHwp,
        left_unopened_when_off: hangul_left_unopened,
    },
};

pub static XML_DATA_PACKAGES: XmlDocuments = XmlDocuments {
    language: Language::DataPackage,
    kinds: &[ObjectKind::XmlDataPackage],
    switch: FeatureSwitch {
        feature: EngineFeature::DocumentPdf,
        left_unopened_when_off: data_package_left_unopened,
    },
};

#[expect(
    clippy::unnecessary_wraps,
    reason = "the type of the switch asks for it"
)]
const fn word_document_left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::WordXmlDocument))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the type of the switch asks for it"
)]
const fn excel_document_left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::ExcelXmlDocument))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the type of the switch asks for it"
)]
const fn hangul_left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::HangulXmlDocument))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the type of the switch asks for it"
)]
const fn data_package_left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(Some(LeftByASwitch::XmlDataPackage))
}

impl FormatModule for XmlDocuments {
    fn kinds(&self) -> &[ObjectKind] {
        self.kinds
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(self.switch)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(EmbeddedContent {
            language: self.language,
            walk: Walk::new(self.language, &object, context.regenerated_reading()),
            object,
            step: Step::Opening,
            ready: VecDeque::new(),
            the_reference_stopped: false,
        }))
    }
}

enum Step<'o> {
    Opening,
    Walking,
    NodesOf { run: Run, text: TextOfAnElement<'o> },
    TheWholeOf { run: Run, handed_on: HandedOn },
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandedOn {
    Nothing,
    AllOfIt,
    ItsTextAsWritten,
    SomeOfIt,
}

struct EmbeddedContent<'o> {
    language: Language,
    object: Object<'o>,
    walk: Walk<'o>,
    step: Step<'o>,
    ready: VecDeque<ModuleOutput<'o>>,
    the_reference_stopped: bool,
}

struct Node {
    window: ObjectWindow,
    markup: Markup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Packing {
    None,
    Deflated,
}

impl<'o> PartSource<'o> for EmbeddedContent<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.ready.pop_front() {
                return Ok(Some(output));
            }
            match std::mem::replace(&mut self.step, Step::Walking) {
                Step::Opening => self.transcode_what_is_not_in_ascii(context)?,
                Step::Walking => self.walk_on(context)?,
                Step::NodesOf { run, text } => self.next_node(run, text, context)?,
                Step::TheWholeOf { run, handed_on } => {
                    self.the_whole_run(&run, handed_on, context)?;
                }
                Step::Ended => {
                    self.step = Step::Ended;
                    return Ok(None);
                }
            }
        }
    }
}

impl<'o> EmbeddedContent<'o> {
    fn transcode_what_is_not_in_ascii(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let read = self
            .object
            .length()
            .min(u64::try_from(DECLARATION_READ).unwrap_or(0));
        let mut starts = vec![0u8; usize::try_from(read).unwrap_or(0)];
        self.object.read_at(0, &mut starts)?;
        let Some(declaration) = declaration_in(&starts) else {
            return Ok(());
        };
        let (characters, known_to_the_reference) = match declaration.characters {
            DeclaredCharacters::ToTranscode {
                characters,
                known_to_the_reference,
            } if characters != CharactersToTranscode::Latin1
                || self.language == Language::Hangul =>
            {
                (characters, known_to_the_reference)
            }
            DeclaredCharacters::ToTranscode { .. } | DeclaredCharacters::ReadInPlace { .. } => {
                return Ok(());
            }
            DeclaredCharacters::Unknown => {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(());
            }
        };
        let mut production = context.produce()?;
        let transcoded = transcode(
            &self.object,
            characters,
            known_to_the_reference,
            u64::try_from(declaration.ends_at).unwrap_or(0),
            production.as_mut(),
        )?;
        if transcoded.malformed {
            context.reached_silently(Limit::DamagedStructure);
        }
        self.object = Object::kept(production.finished(), context.work());
        self.walk = Walk::of_a_transcoded_document(
            self.language,
            self.object.clone(),
            transcoded,
            context.regenerated_reading(),
        );
        Ok(())
    }

    fn walk_on(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let found = self.walk.next_found()?;
        context
            .work()
            .charge_within_the_budget(UNITS_FOR_WHAT_WAS_FOUND)?;
        match found {
            Some(Found::Run(run)) if run.window.length == 0 && !self.the_reference_reads(&run) => {}
            Some(Found::Run(run)) => {
                self.step = if self.the_reference_reads(&run) {
                    self.first_reading(run, context)?
                } else {
                    Step::TheWholeOf {
                        run,
                        handed_on: HandedOn::Nothing,
                    }
                };
            }
            Some(Found::ChunksOfADocument(chunks)) => {
                self.joined_chunks(chunks.as_slice(), context)?;
            }
            None => {
                if self.walk.left_content_it_may_have_misread() {
                    context.reached_silently(Limit::DamagedStructure);
                }
                if self.walk.some_were_left_out {
                    context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
                }
                self.step = Step::Ended;
            }
        }
        Ok(())
    }

    const fn the_reference_reads(&self, run: &Run) -> bool {
        run.read_by_the_reference && !self.the_reference_stopped
    }

    fn first_reading(
        &mut self,
        run: Run,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        if run.holds_markup && run.content != Content::PdfChunk {
            let text = TextOfAnElement::new(
                self.object.clone(),
                run.window,
                Markup::EndsTheText,
                self.walk.numbers,
            );
            return Ok(Step::NodesOf { run, text });
        }
        let node = Node {
            window: run.window,
            markup: if run.content == Content::PdfChunk {
                Markup::IsText
            } else {
                Markup::EndsTheText
            },
        };
        let handed_on = self.as_the_reference_reads(&run, &node, context)?;
        Ok(Step::TheWholeOf { run, handed_on })
    }

    fn next_node(
        &mut self,
        run: Run,
        mut text: TextOfAnElement<'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let from = text.position();
        text.each_piece::<InputError>(&mut |_| Ok(()))?;
        let node = Node {
            window: ObjectWindow {
                offset: from,
                length: text.position().saturating_sub(from),
            },
            markup: Markup::EndsTheText,
        };
        let more = text.pass_the_markup()?;
        if node.window.length > 0 && !self.the_reference_stopped {
            self.as_the_reference_reads(&run, &node, context)?;
        }
        self.step = if more {
            Step::NodesOf { run, text }
        } else {
            Step::TheWholeOf {
                run,
                handed_on: HandedOn::SomeOfIt,
            }
        };
        Ok(())
    }

    fn as_the_reference_reads(
        &mut self,
        run: &Run,
        node: &Node,
        context: &mut ModuleContext,
    ) -> Result<HandedOn, ModuleError> {
        let object = self.object.clone();
        let windows = [node.window];
        let source = Source {
            object: &object,
            windows: &windows,
            markup: node.markup,
            numbers: self.walk.numbers,
        };
        let surveyed = source.surveyed()?;
        if surveyed.blank {
            self.the_reference_stopped |= run.content == Content::PdfChunk;
            return Ok(HandedOn::AllOfIt);
        }
        let (coding, length, packing) = match run.content {
            Content::HangulBinary | Content::HangulScript
                if run.declared.encoding != DeclaredEncoding::Base64 =>
            {
                if surveyed.holds_bytes_past_ascii && self.walk.encoding != Encoding::Utf8 {
                    drop(context.content_owed());
                    return Ok(HandedOn::Nothing);
                }
                (
                    Coding::TheTextItself,
                    surveyed.text_length,
                    if run.declared.compressed && run.declared.encoding == DeclaredEncoding::None {
                        Packing::Deflated
                    } else {
                        Packing::None
                    },
                )
            }
            Content::HangulBinary | Content::HangulScript if run.declared.compressed => {
                let Some(reading) = surveyed.by_the_reference else {
                    self.the_reference_stopped = true;
                    return Ok(HandedOn::Nothing);
                };
                (
                    Coding::Base64AsTheReferenceReadsIt(reading),
                    reading.length,
                    Packing::Deflated,
                )
            }
            Content::OfficeBinary
            | Content::HangulBinary
            | Content::HangulScript
            | Content::PdfChunk
            | Content::PackagePart
            | Content::Drawing
            | Content::Picture
            | Content::PictureOfNoSaidType
            | Content::DeclaredAsBase64
            | Content::PerhapsBase64 => {
                let Some(reading) = surveyed.by_the_reference else {
                    self.the_reference_stopped |= run.content == Content::PdfChunk;
                    return Ok(HandedOn::Nothing);
                };
                (
                    Coding::Base64AsTheReferenceReadsIt(reading),
                    reading.length,
                    Packing::None,
                )
            }
        };
        if run.content == Content::PdfChunk && !starts_with_a_pdf(&source, coding, length)? {
            self.the_reference_stopped = true;
            return Ok(HandedOn::Nothing);
        }
        let whole = match packing {
            Packing::Deflated => self.inflated_as_the_reference_does(&source, coding, context)?,
            Packing::None => {
                self.decoded_as_the_reference_does(&source, coding, length, run, context)?
            }
        };
        Ok(match coding {
            Coding::TheTextItself if whole => HandedOn::ItsTextAsWritten,
            Coding::Base64AsTheReferenceReadsIt(reading)
                if whole && reads_all(reading, &surveyed) =>
            {
                HandedOn::AllOfIt
            }
            Coding::TheTextItself
            | Coding::TheWholeBase64
            | Coding::Base64AsTheReferenceReadsIt(_) => HandedOn::SomeOfIt,
        })
    }

    fn decoded_as_the_reference_does(
        &mut self,
        source: &Source<'_, 'o>,
        coding: Coding,
        length: u64,
        run: &Run,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let owed = context.content_owed();
        if let Err(limit) = context.admit_a_part(length) {
            context.left_out_under(limit).settles(owed);
            return Ok(true);
        }
        let mut production = context.produce()?;
        source.decode_into(coding, &mut |bytes| Ok(production.write(bytes)?))?;
        let kept = production.finished();
        self.ready.push_back(owed.handed_on_as(decoded_part(
            Rc::clone(&kept),
            source.windows,
            FoundBy::TheReference,
            DecodingEnd::WhereTheFormatEndsIt,
            context,
        )));
        self.unpacked(run.content, kept, context)?;
        Ok(true)
    }

    fn inflated_as_the_reference_does(
        &mut self,
        source: &Source<'_, 'o>,
        coding: Coding,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let owed = context.content_owed();
        let most_written = context.room_to_decode();
        let mut production = context.produce()?;
        let inflated = source.inflate_into(coding, most_written, production.as_mut())?;
        let length = production.length();
        if length == 0 {
            self.the_reference_stopped = inflated.ended == InflatingEnd::Damaged;
            released_unfinished(production);
            context
                .left_out_under(Limit::DamagedStructure)
                .settles(owed);
            return Ok(false);
        }
        if inflated.ended == InflatingEnd::PastTheMostWritten {
            context.charge_noting_any_refusal(
                length.saturating_add(
                    most_written
                        .unwrap_or(0)
                        .saturating_sub(length)
                        .saturating_add(1),
                ),
            );
        } else {
            context.charge_noting_any_refusal(length);
        }
        self.ready.push_back(owed.handed_on_as(decoded_part(
            production.finished(),
            source.windows,
            FoundBy::TheReference,
            DecodingEnd::WhereTheFormatEndsIt,
            context,
        )));
        let whole = matches!(
            inflated.ended,
            InflatingEnd::AsTheFormatEndsIt | InflatingEnd::PastTheMostWritten
        );
        if !whole {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(whole)
    }

    fn unpacked(
        &mut self,
        found_as: Content,
        kept: Rc<dyn ObjectBytes>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if !matches!(found_as, Content::OfficeBinary | Content::PackagePart)
            || !is_active_mime(&Object::kept(Rc::clone(&kept), context.work()))?
        {
            return Ok(());
        }
        self.beyond_the_reference(context, |beyond| {
            let packed = Object::kept(kept, beyond.work());
            let mut production = beyond.produce()?;
            let Some(ended) = unpack_into(&packed, beyond.largest_file(), production.as_mut())?
            else {
                released_unfinished(production);
                return Err(refused(Limit::DamagedStructure));
            };
            name_the_end(ended, beyond);
            Ok(Some(Part {
                bytes: PartBytes::Decoded {
                    kept: production.finished(),
                    from: ReadFrom::BytesOtherPartsHold,
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                },
                role: found_by(FoundBy::DebarAlone),
            }))
        })
    }

    fn beyond_the_reference(
        &mut self,
        context: &mut ModuleContext,
        read: impl FnOnce(&mut ModuleContext) -> Result<Option<Part<'o>>, ModuleError>,
    ) -> Result<(), ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(());
        };
        let owed = beyond.content_owed();
        let made = match beyond.no_place_beyond_the_reference() {
            Some(limit) => Err(refused(limit)),
            None => read(&mut beyond),
        };
        let limit = match made {
            Ok(Some(part)) => {
                context.name_what_was_left_out_of(beyond);
                self.ready.push_back(owed.handed_on_as(part));
                return Ok(());
            }
            Ok(None) => {
                owed.was_never_of_this_format("a text that holds no coded bytes");
                context.name_what_was_left_out_of(beyond);
                return Ok(());
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => limit,
            Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
                Limit::AddedScanTime
            }
            Err(error) => return Err(error),
        };
        beyond.left_out_under(limit).settles(owed);
        context.name_what_was_left_out_of(beyond);
        Ok(())
    }

    fn the_whole_run(
        &mut self,
        run: &Run,
        handed_on: HandedOn,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let trial = run.content == Content::HangulBinary && !run.declared.compressed;
        if handed_on == HandedOn::AllOfIt && !trial {
            return Ok(());
        }
        let object = self.object.clone();
        let windows = [run.window];
        let numbers = self.walk.numbers;
        let is_a_document = self.walk.is_a_document();
        let mut decoded = None;
        self.beyond_the_reference(context, |beyond| {
            let object = object.read_again_and_metered_by(beyond.work());
            let source = Source {
                object: &object,
                windows: &windows,
                markup: Markup::IsPassedOver(run.asides),
                numbers,
            };
            let (part, kept) = whole_reading(run, handed_on, is_a_document, &source, beyond)?;
            decoded = kept;
            Ok(part)
        })?;
        if let Some(kept) = decoded {
            self.unpacked(run.content, kept, context)?;
        }
        Ok(())
    }

    fn joined_chunks(
        &mut self,
        chunks: &[ObjectWindow],
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let object = self.object.clone();
        let numbers = self.walk.numbers;
        self.beyond_the_reference(context, |beyond| {
            let object = object.read_again_and_metered_by(beyond.work());
            let source = Source {
                object: &object,
                windows: chunks,
                markup: Markup::IsPassedOver(Asides::EndWhereTheyShould),
                numbers,
            };
            let surveyed = source.surveyed()?;
            decoded_beyond(
                &source,
                Coding::TheWholeBase64,
                surveyed.whole.length,
                beyond,
            )
            .map(|(part, _)| Some(part))
        })?;
        Ok(())
    }
}

type WholeReadingMade<'o> = (Option<Part<'o>>, Option<Rc<dyn ObjectBytes>>);

fn whole_reading<'o>(
    run: &Run,
    handed_on: HandedOn,
    is_a_document: bool,
    source: &Source<'_, 'o>,
    beyond: &mut ModuleContext,
) -> Result<WholeReadingMade<'o>, ModuleError> {
    let surveyed = source.surveyed()?;
    if surveyed.blank {
        return Ok((None, None));
    }
    if run.declared.oddly && is_a_document {
        beyond.reached_silently(Limit::DamagedStructure);
    }
    let is_said_to_be_base64 = match run.content {
        Content::HangulBinary | Content::HangulScript => {
            run.declared.encoding == DeclaredEncoding::Base64
                || (run.declared.oddly && surveyed.whole.is_clean())
        }
        Content::PerhapsBase64 => surveyed.whole.is_clean() && !surveyed.is_a_number_in_hexadecimal,
        Content::Picture if !is_a_document => surveyed.whole.is_clean(),
        Content::PictureOfNoSaidType => {
            surveyed.whole.is_clean()
                || (is_a_document && is_mostly_base64(&surveyed) && !surveyed.is_spaced_as_words())
        }
        Content::OfficeBinary
        | Content::PackagePart
        | Content::Drawing
        | Content::PdfChunk
        | Content::Picture
        | Content::DeclaredAsBase64 => true,
    };
    let may_name_damage = is_said_to_be_base64
        && (is_mostly_base64(&surveyed) || (is_a_document && !surveyed.is_a_placeholder()));
    let may_not_be_base64 = matches!(
        run.content,
        Content::Picture | Content::PictureOfNoSaidType | Content::PerhapsBase64
    );
    let (coding, length) =
        if is_said_to_be_base64 || (!may_not_be_base64 && is_mostly_base64(&surveyed)) {
            if !surveyed.whole.is_clean() && may_name_damage {
                beyond.reached_silently(Limit::DamagedStructure);
            }
            (Coding::TheWholeBase64, surveyed.whole.length)
        } else if may_not_be_base64 {
            return Ok((None, None));
        } else {
            (Coding::TheTextItself, surveyed.text_length)
        };
    let was_handed_on = match handed_on {
        HandedOn::Nothing | HandedOn::SomeOfIt => false,
        HandedOn::AllOfIt => true,
        HandedOn::ItsTextAsWritten => coding == Coding::TheTextItself,
    };
    if run.content == Content::HangulBinary || run.declared.compressed {
        let most_written = beyond.largest_file();
        let mut production = beyond.produce()?;
        let inflated = source.inflate_into(coding, most_written, production.as_mut())?;
        let length = production.length();
        let is_whole = inflated.ended == InflatingEnd::AsTheFormatEndsIt
            && inflated.after_the_end <= LARGEST_OBJECT_LEFT_UNSCANNED;
        if length > 0 && (is_whole || (run.declared.compressed && !was_handed_on)) {
            name_the_end(inflated.ended, beyond);
            return Ok((
                Some(decoded_part(
                    production.finished(),
                    source.windows,
                    FoundBy::DebarAlone,
                    DecodingEnd::WhereTheFormatEndsIt,
                    beyond,
                )),
                None,
            ));
        }
        released_unfinished(production);
        if run.declared.compressed && !was_handed_on {
            beyond.reached_silently(Limit::DamagedStructure);
        }
    }
    if was_handed_on {
        return Ok((None, None));
    }
    if length == 0 {
        if !may_name_damage {
            return Ok((None, None));
        }
        return Err(refused(Limit::DamagedStructure));
    }
    decoded_beyond(source, coding, length, beyond).map(|(part, kept)| (Some(part), Some(kept)))
}

fn decoded_beyond<'o>(
    source: &Source<'_, 'o>,
    coding: Coding,
    length: u64,
    beyond: &mut ModuleContext,
) -> Result<(Part<'o>, Rc<dyn ObjectBytes>), ModuleError> {
    beyond.admit_a_part(length).map_err(refused)?;
    let mut production = beyond.produce()?;
    source.decode_into(coding, &mut |bytes| Ok(production.write(bytes)?))?;
    let kept = production.finished();
    let part = decoded_part(
        Rc::clone(&kept),
        source.windows,
        FoundBy::DebarAlone,
        DecodingEnd::WhereTheFormatEndsIt,
        beyond,
    );
    Ok((part, kept))
}

const fn refused(limit: Limit) -> ModuleError {
    ModuleError::Store(StoreError::Refused(limit))
}

fn name_the_end(ended: InflatingEnd, context: &mut ModuleContext) {
    match ended {
        InflatingEnd::AsTheFormatEndsIt => {}
        InflatingEnd::Damaged | InflatingEnd::InputRanOut => {
            context.reached_silently(Limit::DamagedStructure);
        }
        InflatingEnd::PastTheMostWritten => context.reached_silently(Limit::LargestFile),
    }
}

const fn is_mostly_base64(surveyed: &Surveyed) -> bool {
    let whole = &surveyed.whole;
    whole.digits >= FEWEST_DIGITS_OF_CONTENT_NOT_SAID_TO_BE_BASE64
        && whole.not_digits.saturating_mul(DIGITS_FOR_ONE_THAT_IS_NONE) <= whole.digits
}

const fn reads_all(reading: ReadingOfTheReference, surveyed: &Surveyed) -> bool {
    surveyed.whole.is_clean()
        && reading.starts_at <= surveyed.whole.first_digit_at
        && reading.length == surveyed.whole.length
}

fn starts_with_a_pdf(
    source: &Source<'_, '_>,
    coding: Coding,
    length: u64,
) -> Result<bool, ModuleError> {
    let sought = length
        .saturating_sub(START_OF_A_PDF.length())
        .min(START_OF_A_PDF_SOUGHT_WITHIN);
    let read = usize::try_from(sought.saturating_add(START_OF_A_PDF.length())).unwrap_or(0);
    let mut start = Vec::new();
    let coding = match coding {
        Coding::Base64AsTheReferenceReadsIt(mut reading) => {
            reading.length = reading.length.min(u64::try_from(read).unwrap_or(0));
            Coding::Base64AsTheReferenceReadsIt(reading)
        }
        Coding::TheTextItself | Coding::TheWholeBase64 => coding,
    };
    source.decode_into(coding, &mut |decoded| {
        start.extend_from_slice(decoded);
        Ok(())
    })?;
    Ok(start
        .windows(START_OF_A_PDF.len())
        .take(usize::try_from(sought).unwrap_or(0))
        .any(|start| start.eq_ignore_ascii_case(START_OF_A_PDF)))
}

fn decoded_part<'o>(
    kept: Rc<dyn ObjectBytes>,
    windows: &[ObjectWindow],
    by: FoundBy,
    ended: DecodingEnd,
    context: &ModuleContext,
) -> Part<'o> {
    let mut lies = WhereItLies::noted_in(context.accounts());
    for window in windows {
        lies.read_on_from(*window);
    }
    Part {
        bytes: PartBytes::Decoded {
            kept,
            from: ReadFrom::TheObject(Box::new(lies)),
            ended,
        },
        role: found_by(by),
    }
}

const fn found_by(found_by: FoundBy) -> PartRole {
    PartRole::Child {
        kind: None,
        found_by,
    }
}
