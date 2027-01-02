use std::cell::OnceCell;
use std::collections::VecDeque;
use std::iter;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::byte_store::StoreError;
use crate::context::{ModuleContext, OpenedAs};
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::lines_read::ReadBecause;
use crate::mail::accounts::{Accounts, AlreadyScanned, Unaccounted, reading_of};
use crate::mail::content_left::{
    ContentLeft, Decoded, Irregular, announces_an_encoded_block, as_written_in, first_line_of,
};
use crate::mail::decoded_text::{DecodedLast, DecodedText};
use crate::mail::encoded_blocks::{
    BlockEnded, BlockSearch, EncodedBlock, starts_a_block, without_marks_of_a_quoted_line,
};
use crate::mail::generous_headers::{
    AS_WRITTEN, BINHEX_FILE, ENCRYPTED_PART, EncodingNames, Encodings, HeadersRead, Stated,
    StatedType, changes_how_what_follows_is_read, has_blanks_before_its_colon, is_a_content_header,
    is_a_header, states_a_number_of_bits, states_a_type_or_an_encoding, states_an_encoding,
    states_plain_text,
};
use crate::mail::handed_on::{HandedOn, Reading};
use crate::mail::line_work::{charge_a_header_line, charge_a_part};
use crate::mail::lines::{LineReader, RawLine, Reading as Pass, charge_work_on};
use crate::mail::mailbox_separator::{MAILBOX_SEPARATOR, is_dated_as_a_mailbox_separator};
use crate::mail::marker_lines::is_a_binhex_notice;
use crate::mail::message_start::message_an_ordinary_reader_opens;
use crate::mail::open_sections::{
    BoundaryTaken, Closed, Delimiter, DelimiterKind, OpenSections, ReadBy, SectionStated,
    starts_a_part_of,
};
use crate::mail::typed_bounces::LineTyping;
use crate::mail::written_encodings::{
    WrittenEncodings, holds_an_escape, letters_of_a_line_of_base64,
};
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::Object;

const BYTES_OF_CR_LF: u64 = 2;
const BYTES_THAT_SHOW_A_FILE: u64 = 1024;
const FEWEST_LETTERS_OF_BASE64_NAMED: usize = 8;
const WORK_OF_READING_A_LINE_AGAIN_IN_BYTES: usize = 12;
const WORK_OF_READING_WHAT_HEADERS_STATE_IN_BYTES: usize = 384;
const COMMUNIGATE_PREFIX: &[u8] = b"P I ";
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

pub struct GenerousReader<'o> {
    object: Object<'o>,
    lines: LineReader<'o>,
    handed_on: HandedOn,
    memory: BoundedMemory,
    decoded_last: OnceCell<Rc<DecodedLast>>,
    deepest_level: u32,
    accounts: Accounts,
    sections: OpenSections,
    at: At,
    blocks: BlockSearch,
    binhex_file_follows: bool,
    left: VecDeque<Unaccounted<ContentLeft>>,
    facts: Facts,
    read_up_to: u64,
    previous_ends: u64,
    previous_ended_by: &'static [u8],
    line_end: LineEnd,
    after_a_cut: bool,
    after_a_blank_line: bool,
    first_line: FirstLine,
    parts_handed_on: u64,
    uncertain: Option<(Delimiter, u64)>,
    headers_broken_off: BrokenOff,
    possible_message: Option<PossibleMessage>,
    opened_for: OpenedFor,
    manner: Manner,
    written: WrittenEncodings,
    around: Vec<ContentAround>,
    is_mail: IsMail,
    ways_to_read_it: WaysToReadIt,
    undeclared: Option<UndeclaredDelimiter>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manner {
    EveryMailMessage,
    OnlyWhatIsFound,
}

struct ContentAround {
    content: Content,
    sections_open: usize,
    encodings_from_here_out: Encodings,
}

struct UndeclaredDelimiter {
    boundary: Vec<u8>,
    starts: u64,
    content_before_it_ends: u64,
    ends: u64,
    may_be_cut_from_a_boundary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenedFor {
    WhatItStates,
    TheBlocksOfAText,
}

#[derive(Debug, Clone, Copy)]
struct PossibleMessage {
    starts: u64,
    content_before_it_ends: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstLine {
    OfAMessage,
    ThatMayBeASeparator,
    ASeparator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEnd {
    LikeTheOneBefore,
    AReturnOutOfPlace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrokenOff {
    No,
    AtTheLineBefore,
    BeforeTheNextBlankLine,
}

#[derive(Default)]
struct Facts {
    noted: Vec<Fact>,
    handed_on: usize,
}

enum At {
    Start,
    Preface,
    Headers(Box<Headers>),
    Content(Content),
    OutsideEveryPart {
        after: After,
        encoded: Option<Content>,
    },
    ScannedAsAnObject {
        up_to: u64,
    },
    LeftUntilTheNextDelimiter,
    TheEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Text,
    AClosingDelimiter,
    AnUndeclaredDelimiter,
    LinesRightBelowAnUndeclaredDelimiter,
    AnUncertainDelimiter,
}

const OUTSIDE_EVERY_PART: At = At::OutsideEveryPart {
    after: After::Text,
    encoded: None,
};

struct Headers {
    read: HeadersRead,
    of: HeadersOf,
    level: u32,
    from: u64,
    ended_by_blanks_at: Option<u64>,
    after_a_line_of_blanks: bool,
    within: Encodings,
    line_that_is_no_header: Option<RawLine>,
    file: FileItMayBe,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileItMayBe {
    None,
    StartsAtTheFirstLine,
    StartsAt {
        first_line: u64,
        line_passed_over: Option<u64>,
    },
}

impl Headers {
    fn line_passed_over_at(&mut self, line: &RawLine) -> Option<RawLine> {
        if self.file == FileItMayBe::StartsAtTheFirstLine && !line.text.trim_ascii().is_empty() {
            self.file = FileItMayBe::StartsAt {
                first_line: line.start,
                line_passed_over: None,
            };
        }
        let passed_over = self.line_that_is_no_header.take();
        if let FileItMayBe::StartsAt {
            first_line,
            line_passed_over: line_passed_over @ None,
        } = &mut self.file
        {
            *line_passed_over = passed_over
                .as_ref()
                .map(|passed_over| passed_over.start)
                .filter(|start| start > first_line && is_a_header(&line.text));
        }
        passed_over
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadersOf {
    TheFile,
    AnAttachedMessage,
    APart,
    APartThatIsAMessage,
}

#[derive(Clone)]
struct Content {
    from: u64,
    first_text: Option<u64>,
    encodings: Encodings,
    irregular: Irregular,
    holds: Holds,
    after_an_encoding_it_states: bool,
    stands: Stands,
    facts: Vec<Fact>,
    only_one_decoding_is_stated: bool,
    is_read_where_it_stands: bool,
    base64: Base64,
    elsewhere: Option<Box<StartsElsewhere>>,
}

#[derive(Clone, Default)]
struct StartsElsewhere {
    letters_in_lines_of_base64: usize,
    lines_with_an_escape: usize,
    header_above: HeaderAbove,
    may_start_at: Vec<PlaceItMayStart>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PlaceItMayStart {
    at: u64,
    first_bytes: FirstBytesThere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstBytesThere {
    AFile,
    TextBelowTheHeader,
    TextTheTextAboveHolds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base64 {
    AsStated,
    WhereSomeReadersDecode,
    WhereSomeReadersDecodeFromAnotherPlace,
    BesideANumberOfBits,
    BesideANumberOfBitsFromAnotherPlace,
}

impl Base64 {
    const fn may_start_at_another_place(self) -> bool {
        matches!(
            self,
            Self::WhereSomeReadersDecodeFromAnotherPlace
                | Self::BesideANumberOfBitsFromAnotherPlace
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum HeaderAbove {
    #[default]
    Ended,
    MayGoOnToTheNextLineThatIsNoHeader,
    MayGoOnToTheNextHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IsMail {
    Shown,
    NotShownYet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaysToReadIt {
    One,
    Several,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stands {
    BehindADelimiter,
    InTheTextOfTheObject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    AFile,
    AReport,
    AMessage,
    TextOfTheFileItself,
    ASectionWithoutABoundary,
}

impl<'o> GenerousReader<'o> {
    pub fn new(
        object: &Object<'o>,
        handed_on: HandedOn,
        memory: BoundedMemory,
        deepest_level: u32,
        context: &ModuleContext,
    ) -> Self {
        let object = match context.work_beyond_the_reference() {
            Some(work) => object.clone().read_again_and_metered_by(work),
            None => object.clone(),
        };
        let opened_for = if object
            .lines_read()
            .is_some_and(|read| read.because == ReadBecause::ItsBlocksAreSought)
        {
            OpenedFor::TheBlocksOfAText
        } else {
            OpenedFor::WhatItStates
        };
        let manner = match context.opened_as() {
            OpenedAs::TheKindItIsTypedAs => Manner::EveryMailMessage,
            OpenedAs::AKindItsBeginningShows => Manner::OnlyWhatIsFound,
        };
        Self {
            lines: LineReader::new(&object, 0, object.length(), Pass::Again)
                .reading_ahead_within(context.regenerated_reading()),
            object,
            handed_on,
            memory,
            decoded_last: OnceCell::new(),
            deepest_level,
            accounts: Accounts::default(),
            sections: OpenSections::default(),
            at: At::Start,
            blocks: BlockSearch::default(),
            binhex_file_follows: false,
            left: VecDeque::new(),
            facts: Facts::default(),
            read_up_to: 0,
            previous_ends: 0,
            previous_ended_by: b"",
            line_end: LineEnd::LikeTheOneBefore,
            after_a_cut: false,
            after_a_blank_line: true,
            first_line: FirstLine::OfAMessage,
            parts_handed_on: 0,
            uncertain: None,
            headers_broken_off: BrokenOff::No,
            possible_message: None,
            opened_for,
            manner,
            written: WrittenEncodings::default(),
            around: Vec::new(),
            is_mail: match manner {
                Manner::EveryMailMessage => IsMail::Shown,
                Manner::OnlyWhatIsFound => IsMail::NotShownYet,
            },
            ways_to_read_it: WaysToReadIt::One,
            undeclared: None,
        }
    }

    pub const fn handed_any_part_on(&self) -> bool {
        self.parts_handed_on > 0
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if self.ways_to_read_it == WaysToReadIt::Several && self.is_mail == IsMail::Shown {
                self.ways_to_read_it = WaysToReadIt::One;
                context.reached_silently(Limit::DamagedStructure);
            }
            if self.accounts.any_was_forgotten() {
                context.reached_silently(Limit::DamagedStructure);
            }
            if let Some(fact) = self.facts.next() {
                return Ok(Some(ModuleOutput::Fact(fact)));
            }
            if let Some(content) = self.left.pop_front() {
                if let Some(part) = self.handed_on(content, context)? {
                    return Ok(Some(ModuleOutput::Part(part)));
                }
                continue;
            }
            if matches!(self.at, At::TheEnd) {
                return Ok(None);
            }
            let read = self.read_a_line(context).map_err(ModuleError::Input);
            if contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?.is_none() {
                self.at = At::TheEnd;
            }
        }
    }

    fn handed_on(
        &mut self,
        unaccounted: Unaccounted<ContentLeft>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if let Some(limit) = context.no_place_beyond_the_reference() {
            self.at = At::TheEnd;
            unaccounted.left_out_beyond_the_reference(limit, context);
            for unplaced in self.left.drain(..) {
                unplaced.left_out_beyond_the_reference(limit, context);
            }
            return Ok(None);
        }
        self.parts_handed_on = self.parts_handed_on.saturating_add(1);
        let Some(left) = unaccounted.content().copied() else {
            return Ok(None);
        };
        let made = charge_a_part(&self.object)
            .map_err(ModuleError::Input)
            .and_then(|()| self.part_of(&left, context));
        if matches!(made, Err(ModuleError::Input(_))) {
            self.at = At::TheEnd;
        }
        unaccounted.handed_on_beyond_the_reference(made, context)
    }

    fn part_of(
        &self,
        left: &ContentLeft,
        context: &ModuleContext,
    ) -> Result<Part<'o>, ModuleError> {
        let kind = if left.is_a_message && !self.typed_as_mail(left, context)? {
            Some(ObjectKind::Mail)
        } else {
            None
        };
        let bytes = match left.decoded {
            Decoded::AsWritten => PartBytes::Window {
                offset: left.from,
                length: left.to.saturating_sub(left.from),
            },
            _ => PartBytes::Regenerable(Box::new(self.decoded_as_it_is_read(*left)?)),
        };
        Ok(Part {
            bytes,
            role: PartRole::Child {
                kind,
                found_by: FoundBy::DebarAlone,
            },
        })
    }

    fn decoded_as_it_is_read(&self, left: ContentLeft) -> Result<DecodedText<'o>, ModuleError> {
        let refused = || ModuleError::Store(StoreError::Refused(Limit::ExtraSize));
        let last = if let Some(last) = self.decoded_last.get() {
            last
        } else {
            let last = DecodedLast::within(&self.memory).ok_or_else(refused)?;
            self.decoded_last.get_or_init(|| last)
        };
        DecodedText::of(&self.object, left, last)?.ok_or_else(refused)
    }

    fn typed_as_mail(
        &self,
        left: &ContentLeft,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let first_line = first_line_of(&self.object, left)?;
        self.line_typed_as_mail(&first_line, context)
    }

    fn is_opened_as_mail(
        &self,
        left: &ContentLeft,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        if self.typed_as_mail(left, context)? {
            return Ok(true);
        }
        if self.manner == Manner::EveryMailMessage {
            return Ok(false);
        }
        self.is_a_message_by_its_own_header(left)
    }

    fn header_is_opened_as_mail(
        &self,
        header: &ContentLeft,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let Some(held) = self.lines.held_between(header.from, header.to) else {
            return Ok(self.typed_as_mail(header, context)?
                || self.is_a_message_by_its_own_header(header)?);
        };
        charge_work_on(&self.object, held.len())?;
        let held = Object::held(held.to_vec(), self.object.work());
        let whole = ContentLeft {
            from: 0,
            to: held.length(),
            ..*header
        };
        if self.line_typed_as_mail(&first_line_of(&held, &whole)?, context)? {
            return Ok(true);
        }
        let as_it_is_read = Object::held(as_written_in(&held, &whole)?, self.object.work());
        Ok(message_an_ordinary_reader_opens(&as_it_is_read)?.is_some())
    }

    fn is_a_message_by_its_own_header(&self, left: &ContentLeft) -> Result<bool, InputError> {
        match self.decoded_as_it_is_read(*left) {
            Ok(decoded) => {
                let decoded = Object::kept(Rc::new(decoded), self.object.work());
                Ok(message_an_ordinary_reader_opens(&decoded)?.is_some())
            }
            Err(ModuleError::Input(error)) => Err(error),
            Err(ModuleError::Store(_) | ModuleError::Damaged { .. }) => Ok(false),
        }
    }

    fn line_typed_as_mail(&self, line: &[u8], context: &ModuleContext) -> Result<bool, InputError> {
        context.type_magic().map_or(Ok(false), |magic| {
            LineTyping::charged_to(&self.object, magic)?.types_as_mail(&self.object, line)
        })
    }

    fn read_a_line(&mut self, context: &mut ModuleContext) -> Result<(), InputError> {
        charge_work_on(&self.object, WORK_OF_READING_A_LINE_AGAIN_IN_BYTES)?;
        let Some(line) = self.lines.next_line()? else {
            let end = self.object.length();
            self.end_what_is_open(end, end, context)?;
            self.contents_around_ended(end, context)?;
            let closed = self.sections.close_every_one();
            self.name_the_sections_never_read(&closed);
            if self.handed_on.left_out.any_was_never_read() {
                context.reached_beyond_the_reference(Limit::ExtraSize);
            }
            self.at = At::TheEnd;
            return Ok(());
        };
        self.read_up_to = self.lines.position();
        if matches!(self.at, At::Headers(_)) {
            charge_a_header_line(&self.object, line.text.len())?;
        }
        let previous_ended_by = std::mem::replace(&mut self.previous_ended_by, line.ended_by);
        let ends_what_a_return_began = line.text.is_empty()
            && previous_ended_by == b"\r"
            && (line.ended_by == b"\r\n"
                || self.manner == Manner::OnlyWhatIsFound
                    && line.ended_by == b"\r"
                    && self.lines.goes_past_returns_and_a_line_feed()?);
        if ends_what_a_return_began {
            self.previous_ended_by = b"\r\n";
            self.read_up_to = self.lines.position();
            self.a_line_goes_on_below_the_dashes(&line);
            if let At::Content(content) = &mut self.at {
                content.irregular.the_line_end_goes_on();
            }
            return Ok(());
        }
        let out_of_place = match line.ended_by {
            b"\r" => previous_ended_by.ends_with(b"\n"),
            b"\n" => previous_ended_by.ends_with(b"\r"),
            _ => false,
        };
        self.line_end = if out_of_place {
            LineEnd::AReturnOutOfPlace
        } else {
            LineEnd::LikeTheOneBefore
        };
        let goes_on = std::mem::replace(&mut self.after_a_cut, line.cut);
        if goes_on {
            self.goes_on(&line);
            self.judge(&line, goes_on)?;
        } else {
            self.a_line(&line, context)?;
            self.judge(&line, goes_on)?;
            self.look_for_blocks(&line, context)?;
            self.after_a_blank_line = line.text.trim_ascii().is_empty();
        }
        self.previous_ends = line.ends;
        Ok(())
    }

    fn goes_on(&mut self, line: &RawLine) {
        self.blocks.goes_on(line);
        self.a_line_goes_on_below_the_dashes(line);
        match &mut self.at {
            At::Headers(headers) => {
                headers.read.goes_on(&line.text);
                if line.leaves_bytes_out() {
                    headers.read.leaves_out_bytes_of_its_last_line();
                }
            }
            At::Content(content)
            | At::OutsideEveryPart {
                encoded: Some(content),
                ..
            } => content.irregular.note(line),
            At::OutsideEveryPart { encoded: None, .. }
            | At::Start
            | At::Preface
            | At::ScannedAsAnObject { .. }
            | At::LeftUntilTheNextDelimiter
            | At::TheEnd => {}
        }
    }

    fn a_line(&mut self, line: &RawLine, context: &mut ModuleContext) -> Result<(), InputError> {
        let broken_off = self.headers_broken_off;
        self.headers_broken_off =
            if broken_off == BrokenOff::No || line.text.trim_ascii().is_empty() {
                BrokenOff::No
            } else {
                BrokenOff::BeforeTheNextBlankLine
            };
        let goes_on_after_all = match broken_off {
            BrokenOff::No => false,
            BrokenOff::AtTheLineBefore => {
                is_a_header(&line.text) && !self.header_goes_on_above_text(line)
            }
            BrokenOff::BeforeTheNextBlankLine => {
                changes_how_what_follows_is_read(&line.text, &self.memory)
                    && !(states_a_number_of_bits(&line.text, &self.memory)
                        && self.header_goes_on_above_text(line))
            }
        };
        if goes_on_after_all || !self.places_the_text_may_start_at_are_kept(line, context)? {
            self.may_be_read_in_another_way();
        }
        if let Some(possible) = self.possible_message {
            if is_a_content_header(&line.text) {
                self.possible_message = None;
                self.may_be_read_in_another_way();
                self.another_message(possible, context)?;
            } else if !is_a_header(&line.text) && !matches!(line.text.first(), Some(b' ' | b'\t')) {
                self.possible_message = None;
            }
        }
        if let Some((delimiter, before)) = self.uncertain.take() {
            if is_a_header(&line.text) {
                self.may_be_read_in_another_way();
                self.delimiter_reached(delimiter.starting_a_part(), before, line.start, context)?;
            } else if delimiter.kind == DelimiterKind::Closes {
                self.delimiter_reached(delimiter, before, line.start, context)?;
                if let At::OutsideEveryPart { after, .. } = &mut self.at {
                    *after = After::AnUncertainDelimiter;
                }
            } else {
                self.may_be_read_in_another_way();
            }
        }
        if line.text.is_empty() {
            self.within_what_is_open(line, context)?;
            if broken_off != BrokenOff::No {
                self.what_a_header_broken_off_holds_starts();
            }
            return Ok(());
        }
        if let Some(delimiter) =
            self.sections
                .delimiter(line, self.how_boundaries_are_taken(), &self.object)?
        {
            if self.sections.read_by(delimiter) == ReadBy::SomeReaders && delimiter.certain {
                self.may_be_read_in_another_way();
            }
            if delimiter.certain {
                return self.delimiter_reached(delimiter, line.start, self.read_up_to, context);
            }
            self.uncertain = Some((delimiter, line.start));
        }
        if self.is_right_below_an_undeclared_delimiter(line)
            && is_a_content_header(&line.text)
            && self.takes_undeclared_delimiters(line)?
            && let Some(delimiter) = self.undeclared.take()
        {
            self.may_be_read_in_another_way();
            return self.part_behind(delimiter, line, context);
        }
        self.note_an_undeclared_delimiter_on(line)?;
        if self.first_line != FirstLine::OfAMessage && line.text.starts_with(MAILBOX_SEPARATOR) {
            let in_headers = matches!(self.at, At::Start | At::Headers(_));
            let here = PossibleMessage {
                starts: line.start,
                content_before_it_ends: self.previous_ends,
            };
            let begins_a_message = self.after_a_blank_line || !in_headers;
            if is_dated_as_a_mailbox_separator(&line.text) {
                if begins_a_message {
                    self.another_message(here, context)?;
                }
            } else if self.after_a_blank_line && !in_headers {
                self.possible_message = Some(here);
            }
        }
        self.within_what_is_open(line, context)
    }

    fn headers_end_above(
        &mut self,
        line: &RawLine,
        ended_at: Option<u64>,
        mut headers: Box<Headers>,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let breaks_off_below_an_encoding = ended_at.is_none() && headers.read.states_an_encoding();
        self.headers_ended(headers, ended_at.unwrap_or(line.start), context)?;
        if breaks_off_below_an_encoding {
            self.encoded_text_may_start_at_another_place();
        }
        Ok(())
    }

    fn encoded_text_may_start_at_another_place(&mut self) {
        match &mut self.at {
            At::Content(content) if content.base64 != Base64::AsStated => {
                content.base64_may_start_at_another_place();
                content.elsewhere_too().header_above = HeaderAbove::MayGoOnToTheNextHeader;
            }
            _ => self.may_be_read_in_another_way(),
        }
    }

    fn header_goes_on_above_text(&mut self, line: &RawLine) -> bool {
        let At::Content(content) = &mut self.at else {
            return false;
        };
        let is_text_as_written = match content.holds {
            Holds::AFile | Holds::TextOfTheFileItself => {
                content.base64 != Base64::AsStated || !content.encodings.is_encoded()
            }
            Holds::AReport | Holds::AMessage | Holds::ASectionWithoutABoundary => false,
        };
        if self.manner != Manner::EveryMailMessage
            || !is_text_as_written
            || line.text.starts_with(MAILBOX_SEPARATOR)
        {
            return false;
        }
        content.base64_may_start_at_another_place();
        content.elsewhere_too().header_above = HeaderAbove::MayGoOnToTheNextLineThatIsNoHeader;
        true
    }

    fn places_the_text_may_start_at_are_kept(
        &mut self,
        line: &RawLine,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let At::Content(text) = &mut self.at else {
            return Ok(true);
        };
        if text.header_above() == HeaderAbove::Ended {
            return Ok(true);
        }
        if is_a_content_header(&line.text) {
            if states_a_number_of_bits(&line.text, &self.memory) {
                text.base64 = Base64::BesideANumberOfBitsFromAnotherPlace;
            } else if !states_plain_text(&line.text) {
                text.elsewhere_too().header_above = HeaderAbove::Ended;
                return Ok(false);
            }
        }
        let blank = line.text.trim_ascii().is_empty();
        let ends_the_header = if blank {
            true
        } else if is_a_header(&line.text) {
            text.elsewhere_too().header_above = HeaderAbove::MayGoOnToTheNextLineThatIsNoHeader;
            false
        } else {
            let is_folded = matches!(line.text.first(), Some(b' ' | b'\t'));
            !is_folded
                && std::mem::replace(
                    &mut text.elsewhere_too().header_above,
                    HeaderAbove::MayGoOnToTheNextHeader,
                ) == HeaderAbove::MayGoOnToTheNextLineThatIsNoHeader
        };
        if line.text.is_empty() && !line.leaves_bytes_out() {
            text.elsewhere_too().header_above = HeaderAbove::Ended;
        }
        if !ends_the_header {
            return Ok(true);
        }
        let at = if blank { self.read_up_to } else { line.start };
        let first_bytes = if self.a_file_is_known_at(at, line, context)? {
            FirstBytesThere::AFile
        } else if blank {
            FirstBytesThere::TextBelowTheHeader
        } else {
            FirstBytesThere::TextTheTextAboveHolds
        };
        let At::Content(text) = &mut self.at else {
            return Ok(true);
        };
        if first_bytes == FirstBytesThere::TextTheTextAboveHolds
            && text.base64 != Base64::BesideANumberOfBitsFromAnotherPlace
        {
            return Ok(true);
        }
        let fits = u32::try_from(text.elsewhere_too().may_start_at.len())
            .is_ok_and(|places| places < self.deepest_level);
        if fits {
            text.elsewhere_too()
                .may_start_at
                .push(PlaceItMayStart { at, first_bytes });
        } else {
            text.elsewhere_too().header_above = HeaderAbove::Ended;
        }
        Ok(fits)
    }

    fn a_file_is_known_at(
        &self,
        at: u64,
        line: &RawLine,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let Some(magic) = context.type_magic() else {
            return Ok(false);
        };
        let present = self
            .object
            .length()
            .saturating_sub(at)
            .min(BYTES_THAT_SHOW_A_FILE);
        let mut first_bytes = vec![0u8; usize::try_from(present).unwrap_or(0)];
        self.object.read_at(at, &mut first_bytes)?;
        let typing = LineTyping::charged_to(&self.object, magic)?;
        Ok(typing.knows_a_file_by(&self.object, &first_bytes)?
            || line.start == at && typing.knows_a_file_by(&self.object, &line.text)?)
    }

    fn what_a_header_broken_off_holds_starts(&mut self) {
        let At::Content(content) = &self.at else {
            return;
        };
        if self.manner == Manner::EveryMailMessage
            || !self.has_room_for_another_around()
            || content.stands != Stands::BehindADelimiter
            || content.first_text.is_none()
        {
            return;
        }
        let from = self.read_up_to;
        let content = content.clone();
        let holds = Content {
            from,
            first_text: None,
            ..content.clone()
        };
        self.goes_on_around(content);
        self.at = At::Content(holds);
        self.written.a_body_starts_at(from);
    }

    fn note_an_undeclared_delimiter_on(&mut self, line: &RawLine) -> Result<(), InputError> {
        let goes_on_below_the_dashes = self.a_line_goes_on_below_the_dashes(line);
        if line.text.starts_with(b"--") && !(goes_on_below_the_dashes && is_a_header(&line.text)) {
            self.undeclared = UndeclaredDelimiter::on(line, self.previous_ends);
            if let Some(delimiter) = &mut self.undeclared {
                delimiter.may_be_cut_from_a_boundary = self
                    .sections
                    .may_be_cut_to_the_dashes_of(&delimiter.boundary, &self.object)?;
            }
        }
        Ok(())
    }

    fn a_line_goes_on_below_the_dashes(&mut self, line: &RawLine) -> bool {
        let below = self.undeclared.as_mut().filter(|delimiter| {
            delimiter.may_be_cut_from_a_boundary && delimiter.ends == line.start
        });
        let goes_on = below.is_some();
        if let Some(delimiter) = below {
            delimiter.ends = line.after();
        }
        goes_on
    }

    fn is_right_below_an_undeclared_delimiter(&self, line: &RawLine) -> bool {
        self.undeclared
            .as_ref()
            .is_some_and(|delimiter| delimiter.ends == line.start)
    }

    fn takes_undeclared_delimiters(&mut self, line: &RawLine) -> Result<bool, InputError> {
        let may_be_cut_so = matches!(&self.at, At::Content(_))
            && self.how_boundaries_are_taken() == BoundaryTaken::AlsoAsAReaderMayCutIt
            && self.is_below_the_dashes_of_a_boundary();
        Ok(may_be_cut_so
            || self.goes_on_as_data_past_any_text() && self.is_mail_up_to(line.start)?)
    }

    fn is_below_the_dashes_of_a_boundary(&self) -> bool {
        self.undeclared
            .as_ref()
            .is_some_and(|delimiter| delimiter.may_be_cut_from_a_boundary)
    }

    fn how_boundaries_are_taken(&self) -> BoundaryTaken {
        let a_header_within_the_part_is_read_beside_it = self.manner == Manner::OnlyWhatIsFound
            && self.has_room_for_another_around()
            && matches!(&self.at, At::Content(_));
        if a_header_within_the_part_is_read_beside_it {
            BoundaryTaken::AsStated
        } else {
            BoundaryTaken::AlsoAsAReaderMayCutIt
        }
    }

    const fn goes_on_as_data_past_any_text(&self) -> bool {
        match &self.at {
            At::Content(content) => {
                content.encodings.base64 || self.blocks.a_block_of_any_text_is_open()
            }
            At::OutsideEveryPart { .. }
            | At::Start
            | At::Preface
            | At::Headers(_)
            | At::ScannedAsAnObject { .. }
            | At::LeftUntilTheNextDelimiter
            | At::TheEnd => false,
        }
    }

    fn is_mail_up_to(&self, to: u64) -> Result<bool, InputError> {
        if self.is_mail == IsMail::Shown {
            return Ok(true);
        }
        let At::Content(content) = &self.at else {
            return Ok(false);
        };
        let body = ContentLeft {
            from: content.from,
            to,
            decoded: Decoded::Base64,
            is_a_message: false,
            because: ReadBecause::ItMayBeReadSoToo,
        };
        Ok(content.encodings.base64 && self.written.is_written_in(&self.object, &body)?)
    }

    fn part_behind(
        &mut self,
        delimiter: UndeclaredDelimiter,
        header: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        self.end_what_is_open(delimiter.starts, delimiter.content_before_it_ends, context)?;
        let level = self
            .sections
            .go_on_between_undeclared_delimiters(delimiter.boundary, &self.memory);
        self.at =
            At::Headers(self.headers(HeadersOf::APart, level.saturating_add(1), header.start));
        self.within_what_is_open(header, context)
    }

    fn another_message(
        &mut self,
        message: PossibleMessage,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        self.end_what_is_open(message.starts, message.content_before_it_ends, context)?;
        self.contents_around_ended(message.content_before_it_ends, context)?;
        let closed = self.sections.another_message();
        self.name_the_sections_never_read(&closed);
        self.at = At::Headers(self.headers(HeadersOf::TheFile, 0, message.starts));
        Ok(())
    }

    fn within_what_is_open(
        &mut self,
        line: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let blank = line.text.trim_ascii().is_empty();
        match std::mem::replace(&mut self.at, OUTSIDE_EVERY_PART) {
            At::Start => {
                self.first_line = if is_dated_as_a_mailbox_separator(&line.text) {
                    FirstLine::ASeparator
                } else if line.text.starts_with(MAILBOX_SEPARATOR) {
                    FirstLine::ThatMayBeASeparator
                } else {
                    FirstLine::OfAMessage
                };
                self.at = if line.text.starts_with(COMMUNIGATE_PREFIX) {
                    At::Preface
                } else {
                    At::Headers(self.headers(HeadersOf::TheFile, 0, 0))
                };
                if let Some(text) = line.text.strip_prefix(BYTE_ORDER_MARK) {
                    let mark = u64::try_from(BYTE_ORDER_MARK.len()).unwrap_or(u64::MAX);
                    let unmarked = RawLine {
                        start: line.start.saturating_add(mark),
                        text: text.to_vec(),
                        ..line.clone()
                    };
                    return self.within_what_is_open(&unmarked, context);
                }
                if matches!(self.at, At::Preface) {
                    return Ok(());
                }
                self.within_what_is_open(line, context)
            }
            At::Preface => {
                self.at = if blank {
                    At::Headers(self.headers(HeadersOf::TheFile, 0, self.read_up_to))
                } else {
                    At::Preface
                };
                Ok(())
            }
            At::Headers(headers) => self.within_headers(headers, line, context),
            At::Content(mut part) => {
                if let Some(headers) = self.headers_in_the_text_of(&part, line, context)? {
                    return self.within_headers(headers, line, context);
                }
                part.irregular.note(line);
                if part.holds == Holds::AReport && !blank {
                    let goes_on =
                        is_a_header(&line.text) || matches!(line.text.first(), Some(b' ' | b'\t'));
                    if part.after_an_encoding_it_states && !goes_on {
                        self.may_be_read_in_another_way();
                    }
                    part.after_an_encoding_it_states = states_an_encoding(&line.text)
                        || (part.after_an_encoding_it_states && goes_on);
                }
                if !blank && part.first_text.is_none() {
                    part.first_text = Some(line.start);
                    part.encodings.as_written |=
                        part.holds == Holds::AMessage && is_a_header(&line.text);
                    self.sections.text_before_a_delimiter();
                }
                self.at = At::Content(part);
                Ok(())
            }
            At::OutsideEveryPart { after, encoded } => {
                self.outside_every_part(after, encoded, line, context)
            }
            At::ScannedAsAnObject { up_to } => {
                if !blank && (line.ends > up_to || line.is_not_kept_as_written()) {
                    self.may_be_read_in_another_way();
                }
                self.at = At::ScannedAsAnObject { up_to };
                Ok(())
            }
            unread @ (At::LeftUntilTheNextDelimiter | At::TheEnd) => {
                self.at = unread;
                Ok(())
            }
        }
    }

    fn outside_every_part(
        &mut self,
        after: After,
        mut encoded: Option<Content>,
        line: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let blank = line.text.trim_ascii().is_empty();
        let is_right_below = after == After::LinesRightBelowAnUndeclaredDelimiter;
        let is_below_a_delimiter = is_right_below || after == After::AnUndeclaredDelimiter;
        let is_in_a_stated_section = is_below_a_delimiter && self.sections.how_many_are_open() > 0;
        if after != After::Text
            && is_a_content_header(&line.text)
            && (is_in_a_stated_section || self.is_mail == IsMail::Shown)
        {
            if is_below_a_delimiter && let Some(delimiter) = self.undeclared.take() {
                self.at = At::OutsideEveryPart { after, encoded };
                if !is_right_below {
                    self.may_be_read_in_another_way();
                }
                return self.part_behind(delimiter, line, context);
            }
            self.blocks.end(line.start);
            self.blocks_ended(context)?;
            if let Some(text) = encoded {
                self.content_ended(&text, line.start, context)?;
            }
            let level = self.sections.innermost().map_or(0, |section| section.level);
            self.at =
                At::Headers(self.headers(HeadersOf::APart, level.saturating_add(1), line.start));
            return self.within_what_is_open(line, context);
        }
        if !blank {
            if after == After::AnUncertainDelimiter {
                self.may_be_read_in_another_way();
            }
            self.sections.text_before_a_delimiter();
        }
        if let Some(text) = &mut encoded {
            text.irregular.note(line);
            if !blank {
                text.first_text.get_or_insert(line.start);
            }
        }
        self.at = At::OutsideEveryPart {
            encoded,
            after: if line.text.starts_with(b"--") {
                After::AnUndeclaredDelimiter
            } else if blank && (!is_right_below || !line.text.is_empty()) {
                after
            } else if is_right_below && !line.text.is_empty()
                || after == After::AnUndeclaredDelimiter && self.manner == Manner::OnlyWhatIsFound
            {
                After::LinesRightBelowAnUndeclaredDelimiter
            } else {
                After::Text
            },
        };
        Ok(())
    }

    fn within_headers(
        &mut self,
        mut headers: Box<Headers>,
        line: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let text = line.text.as_slice();
        let passed_over = headers.line_passed_over_at(line);
        if !is_a_header(text)
            && let Some(first) = passed_over
        {
            self.headers_ended(headers, first.start, context)?;
            self.a_line(&first, context)?;
            self.a_line(line, context)?;
            if text.trim_ascii().is_empty() {
                self.what_a_header_broken_off_holds_starts();
            } else {
                self.headers_broken_off = BrokenOff::BeforeTheNextBlankLine;
            }
            return Ok(());
        }
        if !headers.read.any_line() && !text.trim_ascii().is_empty() {
            if passed_over.is_none()
                && headers.of == HeadersOf::AnAttachedMessage
                && !headers.after_a_line_of_blanks
                && !line.is_not_kept_as_written()
                && let Some(up_to) = self.handed_on.reached_from_between(
                    headers.from,
                    line.start,
                    Reading::AsWritten,
                )
                && self.line_typed_as_mail(text, context)?
            {
                self.handed_on
                    .left_out
                    .is_read_in_the_object_handed_on(headers.from, up_to);
                self.at = At::ScannedAsAnObject { up_to };
                return Ok(());
            }
        } else if text.trim_ascii().is_empty() {
            if matches!(
                headers.of,
                HeadersOf::TheFile | HeadersOf::AnAttachedMessage
            ) && !headers.read.any_line()
            {
                headers.after_a_line_of_blanks |= !text.is_empty();
                self.at = At::Headers(headers);
            } else if text.is_empty() {
                self.headers_ended(headers, self.read_up_to, context)?;
                if self.line_end == LineEnd::AReturnOutOfPlace {
                    self.headers_broken_off = BrokenOff::AtTheLineBefore;
                }
            } else {
                headers.ended_by_blanks_at = Some(self.read_up_to);
                self.at = At::Headers(headers);
            }
            return Ok(());
        }
        let is_folded = matches!(text.first(), Some(b' ' | b'\t'));
        let may_be_encoded = headers.within.is_encoded() || headers.read.stated_an_encoding_above();
        let continues = is_folded || !may_be_encoded && headers.read.goes_on_with_a_parameter(text);
        let ended_at = headers.ended_by_blanks_at.take();
        let may_be_a_delimiter =
            continues && headers.read.any_line() && text.trim_ascii_start().starts_with(b"--");
        if may_be_a_delimiter {
            if line.leaves_bytes_out() {
                self.may_be_read_in_another_way();
            }
            headers.read.finish_the_header();
        }
        let goes_on = continues
            && headers.read.any_line()
            && !(may_be_a_delimiter && starts_a_part_of(line, headers.read.boundaries()));
        charge_work_on(&self.object, headers.read.boundaries().take_work_in_bytes())?;
        if !goes_on && has_blanks_before_its_colon(text) && headers.read.states_an_encoding() {
            self.may_be_read_in_another_way();
        }
        if goes_on {
            headers.read.goes_on(text);
        } else if is_a_header(text) {
            headers.read.starts(text);
        } else {
            if ended_at.is_none() && headers.read.states_nothing_yet() && !starts_a_block(text) {
                if self.first_line == FirstLine::ASeparator && headers.of == HeadersOf::TheFile {
                    self.may_be_read_in_another_way();
                }
                headers.line_that_is_no_header = Some(line.clone());
                self.at = At::Headers(headers);
                return Ok(());
            }
            self.headers_end_above(line, ended_at, headers, context)?;
            self.a_line(line, context)?;
            if !starts_a_block(text) {
                self.headers_broken_off = BrokenOff::AtTheLineBefore;
            }
            return Ok(());
        }
        if line.leaves_bytes_out() {
            headers.read.leaves_out_bytes_of_its_last_line();
        }
        self.at = At::Headers(headers);
        Ok(())
    }

    fn headers_ended(
        &mut self,
        headers: Box<Headers>,
        from: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        charge_work_on(&self.object, WORK_OF_READING_WHAT_HEADERS_STATE_IN_BYTES)?;
        let Headers {
            read,
            of,
            level,
            within,
            file,
            ..
        } = *headers;
        if let FileItMayBe::StartsAt {
            first_line,
            line_passed_over,
        } = file
            && read.any_line()
        {
            for starts in iter::once(first_line).chain(line_passed_over) {
                self.is_read_as_a_file_too(starts, context)?;
            }
        }
        if self.first_line == FirstLine::ASeparator
            && of == HeadersOf::TheFile
            && !read.any_header_of_mail()
        {
            self.may_be_read_in_another_way();
        }
        let stated = read.finished();
        let base64 = if self.manner != Manner::EveryMailMessage || within.is_encoded() {
            Base64::AsStated
        } else if stated.states_only_a_number_of_bits() {
            Base64::BesideANumberOfBits
        } else if !stated.readings().is_encoded() && stated.states_an_encoding_some_readers_decode()
        {
            Base64::WhereSomeReadersDecode
        } else {
            Base64::AsStated
        };
        if self.manner == Manner::EveryMailMessage {
            for fact in &stated.facts {
                self.facts.note(*fact);
            }
        }
        self.binhex_file_follows |=
            self.manner == Manner::EveryMailMessage && stated.is_a_binhex_file;
        for limit in &stated.limits {
            if *limit == Limit::DamagedStructure {
                self.may_be_read_in_another_way();
            } else {
                context.reached_silently(*limit);
            }
        }
        self.written.a_body_starts_at(from);
        let stands = match of {
            HeadersOf::AnAttachedMessage => self.where_an_attached_message_stands(),
            HeadersOf::TheFile => Stands::InTheTextOfTheObject,
            HeadersOf::APart | HeadersOf::APartThatIsAMessage => Stands::BehindADelimiter,
        };
        let is_a_message = stated.says_it_is(StatedType::Message)
            || (of == HeadersOf::APartThatIsAMessage && stated.says_no_type());
        let states_a_section = stated.says_it_is(StatedType::Multipart)
            || stated.says_it_is(StatedType::MultipartOfMessages);
        let opens_a_section = !stated.boundaries.is_empty()
            && match self.manner {
                Manner::EveryMailMessage => true,
                Manner::OnlyWhatIsFound => {
                    states_a_section && !stated.boundaries.none_can_delimit_parts()
                }
            };
        self.at = if opens_a_section {
            self.section(stated, within, level, from, is_a_message, context)
        } else if is_a_message {
            if states_a_section {
                self.may_be_read_in_another_way();
            }
            self.attached_message(stated.readings_within(within), level, from, stands, context)
        } else {
            let holds = if states_a_section {
                Holds::ASectionWithoutABoundary
            } else if stated.says_it_is(StatedType::Report) {
                Holds::AReport
            } else if of == HeadersOf::TheFile && stated.says_nothing() {
                Holds::TextOfTheFileItself
            } else {
                Holds::AFile
            };
            At::Content(Content {
                stands,
                base64,
                ..Content::starting(from, stated.readings_within(within), holds)
                    .stated_with(stated.facts)
            })
        };
        Ok(())
    }

    fn headers(&self, of: HeadersOf, level: u32, from: u64) -> Box<Headers> {
        Box::new(Headers {
            read: HeadersRead::within(
                &self.memory,
                match self.is_mail {
                    IsMail::Shown => EncodingNames::WhereverTheyStand,
                    IsMail::NotShownYet => EncodingNames::OnlyAsMailReadersKnowThem,
                },
            ),
            of,
            level,
            from,
            ended_by_blanks_at: None,
            after_a_line_of_blanks: false,
            within: self
                .sections
                .innermost()
                .filter(|_| matches!(of, HeadersOf::APart | HeadersOf::APartThatIsAMessage))
                .map_or_else(Encodings::default, |section| section.encodings),
            line_that_is_no_header: None,
            file: FileItMayBe::None,
        })
    }

    fn headers_in_the_text_of(
        &mut self,
        open: &Content,
        line: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<Option<Box<Headers>>, InputError> {
        if self.manner == Manner::EveryMailMessage {
            return Ok(None);
        }
        let is_the_message_as_written =
            open.holds == Holds::AMessage && open.first_text.is_none() && is_a_header(&line.text);
        if !is_the_message_as_written && !states_a_type_or_an_encoding(&line.text) {
            return Ok(None);
        }
        let is_read_whole = open.encodings.is_encoded() || open.stands == Stands::BehindADelimiter;
        if is_read_whole {
            let interrupted = Content {
                is_read_where_it_stands: true,
                ..open.clone()
            };
            self.interrupted_by(interrupted, line, context)?;
        } else {
            self.content_ended(open, line.start.min(self.previous_ends), context)?;
        }
        let level = self.sections.innermost().map_or(0, |section| section.level);
        let mut headers = self.headers(HeadersOf::AnAttachedMessage, level, line.start);
        if is_the_message_as_written {
            headers.file = FileItMayBe::StartsAtTheFirstLine;
        }
        Ok(Some(headers))
    }

    fn interrupted_by(
        &mut self,
        mut interrupted: Content,
        line: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        if self.has_room_for_another_around() {
            interrupted.first_text.get_or_insert(line.start);
            self.goes_on_around(interrupted);
            Ok(())
        } else {
            self.may_be_read_in_another_way();
            self.content_ended(&interrupted, line.start.min(self.previous_ends), context)
        }
    }

    fn has_room_for_another_around(&self) -> bool {
        u32::try_from(self.around.len()).is_ok_and(|around| around < self.deepest_level)
    }

    fn goes_on_around(&mut self, content: Content) {
        let further_out = self.encodings_around();
        self.around.push(ContentAround {
            sections_open: self.sections.how_many_are_open(),
            encodings_from_here_out: Encodings {
                as_written: further_out.as_written || content.encodings.as_written,
                base64: further_out.base64 || content.encodings.base64,
                quoted_printable: further_out.quoted_printable
                    || content.encodings.quoted_printable,
            },
            content,
        });
    }

    fn contents_around_ended_by(
        &mut self,
        delimiter: Delimiter,
        to: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        while let Some(around) = self
            .around
            .pop_if(|around| delimiter.is_of_one_of_the_first(around.sections_open))
        {
            self.content_ended(&around.content, to, context)?;
        }
        Ok(())
    }

    fn contents_around_ended(
        &mut self,
        to: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        while let Some(around) = self.around.pop() {
            self.content_ended(&around.content, to, context)?;
        }
        Ok(())
    }

    fn encodings_around(&self) -> Encodings {
        self.around
            .last()
            .map_or_default(|around| around.encodings_from_here_out)
    }

    fn is_decoded_around(&self) -> bool {
        self.encodings_around().quoted_printable
    }

    fn judge(&mut self, line: &RawLine, goes_on: bool) -> Result<(), InputError> {
        if self.manner == Manner::EveryMailMessage {
            return self.count_what_may_be_encoded_in(line);
        }
        let open = match &self.at {
            At::Content(content)
            | At::OutsideEveryPart {
                encoded: Some(content),
                ..
            } => Some(content),
            At::OutsideEveryPart { encoded: None, .. }
            | At::Start
            | At::Preface
            | At::Headers(_)
            | At::ScannedAsAnObject { .. }
            | At::LeftUntilTheNextDelimiter
            | At::TheEnd => None,
        };
        let mut sought = self.encodings_around();
        if let Some(content) = open {
            sought.base64 |= content.encodings.base64;
            sought.quoted_printable |= content.encodings.quoted_printable;
        }
        self.written.read(line, goes_on, sought, &self.object)
    }

    fn count_what_may_be_encoded_in(&mut self, line: &RawLine) -> Result<(), InputError> {
        if let At::Content(content) = &mut self.at
            && (content.base64.may_start_at_another_place()
                || content.base64 == Base64::WhereSomeReadersDecode)
        {
            charge_work_on(&self.object, line.text.len())?;
            let undone = content.base64 == Base64::BesideANumberOfBitsFromAnotherPlace
                && holds_an_escape(&line.text);
            let elsewhere = content.elsewhere_too();
            elsewhere.letters_in_lines_of_base64 = elsewhere
                .letters_in_lines_of_base64
                .saturating_add(letters_of_a_line_of_base64(&line.text));
            elsewhere.lines_with_an_escape = elsewhere
                .lines_with_an_escape
                .saturating_add(usize::from(undone));
        }
        Ok(())
    }

    const fn may_be_read_in_another_way(&mut self) {
        self.ways_to_read_it = WaysToReadIt::Several;
    }

    fn name_the_sections_never_read(&mut self, closed: &[Closed]) {
        if closed.contains(&Closed::WithItsDelimiterNeverSeen) {
            self.may_be_read_in_another_way();
        }
    }

    fn is_read_as_a_file_too(
        &mut self,
        from: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let its_header = ContentLeft {
            from,
            to: self.read_up_to,
            decoded: Decoded::AsWritten,
            is_a_message: true,
            because: ReadBecause::ItMayBeReadSoToo,
        };
        if self.header_is_opened_as_mail(&its_header, context)? {
            return Ok(());
        }
        if !self.has_room_for_another_around() {
            self.may_be_read_in_another_way();
            return Ok(());
        }
        self.goes_on_around(Content {
            stands: self.where_an_attached_message_stands(),
            first_text: Some(from),
            ..Content::starting(from, AS_WRITTEN, Holds::AFile)
        });
        Ok(())
    }

    fn headers_of_an_attached_message(&self, level: u32, from: u64) -> At {
        let mut headers = self.headers(HeadersOf::AnAttachedMessage, level, from);
        headers.file = FileItMayBe::StartsAtTheFirstLine;
        At::Headers(headers)
    }

    fn where_an_attached_message_stands(&self) -> Stands {
        if self.sections.how_many_are_open() > 0 {
            Stands::BehindADelimiter
        } else {
            Stands::InTheTextOfTheObject
        }
    }

    fn attached_message(
        &self,
        encodings: Encodings,
        level: u32,
        from: u64,
        stands: Stands,
        context: &mut ModuleContext,
    ) -> At {
        if encodings.is_encoded() {
            return At::Content(Content {
                stands,
                ..Content::starting(from, encodings, Holds::AMessage)
            });
        }
        let level = match self.manner {
            Manner::EveryMailMessage => level.saturating_add(1),
            Manner::OnlyWhatIsFound => level,
        };
        if level > self.deepest_level {
            context.reached_silently(Limit::DeepestLevel);
            return At::LeftUntilTheNextDelimiter;
        }
        self.headers_of_an_attached_message(level, from)
    }

    fn section(
        &mut self,
        stated: Stated,
        within: Encodings,
        level: u32,
        from: u64,
        is_a_message: bool,
        context: &mut ModuleContext,
    ) -> At {
        if level > self.deepest_level {
            context.reached_silently(Limit::DeepestLevel);
            return At::LeftUntilTheNextDelimiter;
        }
        let readings = stated.readings();
        let only_a_section = stated.is_only_a_section() && !is_a_message;
        let kind_of_section = if stated.says_it_is(StatedType::MultipartOfMessages) {
            SectionStated::MultipartOfMessages
        } else if stated.says_it_is(StatedType::Multipart) {
            SectionStated::Multipart
        } else {
            SectionStated::OnlyABoundary
        };
        if !only_a_section && readings.is_encoded() {
            self.may_be_read_in_another_way();
        }
        let encodings = stated.readings_within(within);
        self.sections
            .open(stated.boundaries, kind_of_section, level, encodings);
        if is_a_message {
            self.headers_of_an_attached_message(level, from)
        } else if only_a_section {
            At::OutsideEveryPart {
                after: After::Text,
                encoded: Content::around_the_parts(from, encodings),
            }
        } else {
            At::Content(Content::starting(from, readings, Holds::AFile))
        }
    }

    fn delimiter_reached(
        &mut self,
        delimiter: Delimiter,
        starts: u64,
        ends: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let ends_text_of_a_later_message = self.sections.is_of_an_earlier_message(delimiter)
            && matches!(&self.at, At::Content(part)
                if part.encodings.base64 || part.encodings.quoted_printable);
        if ends_text_of_a_later_message {
            self.may_be_read_in_another_way();
        }
        let content_ends = starts.min(self.previous_ends);
        let every_reader_ends_it_here = delimiter.certain
            && !ends_text_of_a_later_message
            && self.sections.read_by(delimiter) != ReadBy::SomeReaders;
        if every_reader_ends_it_here && let At::Content(part) = &self.at {
            context.a_part_ends_at_its_delimiter(part.from, content_ends);
        }
        self.end_what_is_open(starts, content_ends, context)?;
        self.contents_around_ended_by(delimiter, content_ends, context)?;
        let cut_in_two_ways = self.sections.is_cut_in_another_way_by(delimiter);
        self.binhex_file_follows &= !every_reader_ends_it_here;
        let closed = self.sections.reached(delimiter);
        self.name_the_sections_never_read(&closed);
        if every_reader_ends_it_here && delimiter.kind == DelimiterKind::StartsAPart {
            self.is_mail = IsMail::Shown;
        }
        if cut_in_two_ways {
            self.is_mail = IsMail::Shown;
            self.may_be_read_in_another_way();
        }
        self.at = match delimiter.kind {
            DelimiterKind::Closes => At::OutsideEveryPart {
                after: After::AClosingDelimiter,
                encoded: self
                    .sections
                    .innermost()
                    .and_then(|section| Content::around_the_parts(ends, section.encodings)),
            },
            DelimiterKind::StartsAPart => {
                let (level, holds_messages) =
                    self.sections.innermost().map_or((0, false), |section| {
                        (
                            section.level,
                            section.stated == SectionStated::MultipartOfMessages,
                        )
                    });
                let of = if holds_messages {
                    HeadersOf::APartThatIsAMessage
                } else {
                    HeadersOf::APart
                };
                At::Headers(self.headers(of, level.saturating_add(1), ends))
            }
        };
        Ok(())
    }

    fn end_what_is_open(
        &mut self,
        at: u64,
        content_ends: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        self.blocks.end(at);
        self.blocks_ended(context)?;
        match std::mem::replace(&mut self.at, OUTSIDE_EVERY_PART) {
            At::Headers(mut headers) => {
                if let Some(first) = headers.line_that_is_no_header.take() {
                    self.headers_ended(headers, first.start, context)?;
                    self.within_what_is_open(&first, context)?;
                    return self.end_what_is_open(at, content_ends, context);
                }
                if self.manner == Manner::OnlyWhatIsFound {
                    headers.read.pass_over_the_limits_reached();
                }
                self.headers_ended(headers, at, context)?;
            }
            At::Content(part)
            | At::OutsideEveryPart {
                encoded: Some(part),
                ..
            } => self.content_ended(&part, content_ends, context)?,
            At::OutsideEveryPart { encoded: None, .. }
            | At::Start
            | At::Preface
            | At::ScannedAsAnObject { .. }
            | At::LeftUntilTheNextDelimiter
            | At::TheEnd => {}
        }
        Ok(())
    }

    fn content_ended(
        &mut self,
        part: &Content,
        to: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let Some(first_text) = part.first_text.filter(|first| *first < to) else {
            return Ok(());
        };
        if self.manner == Manner::OnlyWhatIsFound {
            return self.hand_on_what_is_found_in(part, to, context);
        }
        if part.holds == Holds::ASectionWithoutABoundary {
            self.may_be_read_in_another_way();
        }
        for (stated, reading, decoded) in [
            (part.encodings.base64, Reading::Base64, Decoded::Base64),
            (
                part.encodings.quoted_printable,
                Reading::QuotedPrintable,
                Decoded::QuotedPrintable,
            ),
            (
                part.encodings.as_written,
                Reading::AsWritten,
                Decoded::AsWritten,
            ),
        ] {
            if !stated {
                continue;
            }
            let found = ContentLeft {
                from: part.from,
                to,
                decoded,
                is_a_message: part.holds == Holds::AMessage,
                because: self.why_read(part, reading),
            };
            let lies_in_the_text_of_the_object =
                part.holds == Holds::TextOfTheFileItself && decoded == Decoded::AsWritten;
            let last_start = if lies_in_the_text_of_the_object {
                to
            } else {
                first_text
            };
            self.note_what_was_left_out_is_read_in(&found, last_start);
            let scanned = match part.holds {
                Holds::TextOfTheFileItself => {
                    AlreadyScanned::as_the_text_of_the_object(&self.object, &found)
                }
                Holds::AFile
                | Holds::AReport
                | Holds::AMessage
                | Holds::ASectionWithoutABoundary => {
                    AlreadyScanned::in_a_part_handed_on(&self.handed_on, &found, first_text)
                }
            };
            let read_another_way = part.holds != Holds::TextOfTheFileItself
                && part.irregular.another_reading_of(reading);
            let left_as_text =
                found.is_a_message && scanned.is_some() && !self.typed_as_mail(&found, context)?;
            self.account_for(
                found,
                scanned.filter(|_| !read_another_way && !left_as_text),
                context,
            )?;
            if part.irregular.goes_on_after_padding() {
                self.account_for_what_goes_on_after_padding(found, context)?;
            }
        }
        self.text_ended_that_may_start_at_another_place(part, to, context)
    }

    fn text_ended_that_may_start_at_another_place(
        &mut self,
        part: &Content,
        to: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let from = |from, decoded| ContentLeft {
            from,
            to,
            decoded,
            is_a_message: false,
            because: ReadBecause::ItMayBeReadSoToo,
        };
        let Some(elsewhere) = part.elsewhere.as_deref() else {
            return Ok(());
        };
        let is_decoded_from_each = part.base64 == Base64::BesideANumberOfBitsFromAnotherPlace;
        if part.base64.may_start_at_another_place()
            && elsewhere.letters_in_lines_of_base64 >= FEWEST_LETTERS_OF_BASE64_NAMED
        {
            self.may_be_read_in_another_way();
        }
        let holds_escapes = is_decoded_from_each && elsewhere.lines_with_an_escape > 0;
        if holds_escapes {
            self.account_for(from(part.from, Decoded::QuotedPrintable), None, context)?;
        }
        for place in elsewhere.may_start_at.iter().filter(|place| place.at < to) {
            let found = from(place.at, Decoded::AsWritten);
            let is_text_the_text_above_holds = match place.first_bytes {
                FirstBytesThere::AFile => false,
                FirstBytesThere::TextBelowTheHeader => {
                    self.handed_on.a_text_was_given_from(place.at)
                }
                FirstBytesThere::TextTheTextAboveHolds => true,
            };
            let scanned = if is_text_the_text_above_holds {
                AlreadyScanned::as_the_text_of_the_object(&self.object, &found)
            } else if part.irregular.another_reading_of(Reading::AsWritten) {
                None
            } else {
                AlreadyScanned::in_a_part_handed_on(&self.handed_on, &found, place.at)
            };
            self.account_for(found, scanned, context)?;
            if is_decoded_from_each {
                self.account_for(from(place.at, Decoded::Base64), None, context)?;
            }
            if holds_escapes {
                self.account_for(from(place.at, Decoded::QuotedPrintable), None, context)?;
            }
        }
        Ok(())
    }

    fn hand_on_what_is_found_in(
        &mut self,
        part: &Content,
        to: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let read_as = |decoded| ContentLeft {
            from: part.from,
            to,
            decoded,
            is_a_message: false,
            because: ReadBecause::ItMayBeReadSoToo,
        };
        let mut is_encoded = false;
        for (stated, decoded) in [
            (part.encodings.base64, Decoded::Base64),
            (part.encodings.quoted_printable, Decoded::QuotedPrintable),
        ] {
            let found = read_as(decoded);
            if !stated || !self.written.is_written_in(&self.object, &found)? {
                continue;
            }
            is_encoded = true;
            self.is_mail = IsMail::Shown;
            self.hand_on_as_its_header_states(part, found, context)?;
        }
        let is_a_part = part.stands == Stands::BehindADelimiter;
        if is_encoded || is_a_part {
            for fact in &part.facts {
                self.facts.note(*fact);
            }
        }
        if is_encoded {
            return Ok(());
        }
        let as_written = read_as(Decoded::AsWritten);
        let is_a_message_already_read = part.holds == Holds::AMessage
            && part.is_read_where_it_stands
            && self.is_opened_as_mail(&as_written, context)?;
        if is_a_part && !is_a_message_already_read {
            self.hand_on_as_its_header_states(part, as_written, context)?;
        }
        let its_blocks_were_passed_over =
            part.encodings.quoted_printable && !part.encodings.as_written;
        if its_blocks_were_passed_over && announces_an_encoded_block(&self.object, &as_written)? {
            self.left.push_back(self.accounts.found(ContentLeft {
                is_a_message: true,
                because: ReadBecause::ItsBlocksAreSought,
                ..as_written
            }));
        }
        Ok(())
    }

    fn hand_on_as_its_header_states(
        &mut self,
        part: &Content,
        found: ContentLeft,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let is_only_said_to_be_a_message =
            part.holds == Holds::AMessage && !self.is_opened_as_mail(&found, context)?;
        let as_a_message = is_only_said_to_be_a_message.then_some(ContentLeft {
            is_a_message: true,
            ..found
        });
        for read in iter::once(found).chain(as_a_message) {
            self.account_for(read, None, context)?;
            if part.irregular.goes_on_after_padding() {
                self.account_for_what_goes_on_after_padding(read, context)?;
            }
        }
        Ok(())
    }

    fn note_what_was_left_out_is_read_in(&mut self, found: &ContentLeft, last_start: u64) {
        let left_out = &mut self.handed_on.left_out;
        if found.is_a_message && found.decoded == Decoded::AsWritten {
            left_out.is_read_in_the_object_handed_on(found.from, found.to);
        }
        let nothing_lies_before_the_line_that_ends_it =
            found.to.saturating_add(BYTES_OF_CR_LF) >= self.previous_ends;
        let up_to = if nothing_lies_before_the_line_that_ends_it {
            self.read_up_to.max(found.to)
        } else {
            found.to
        };
        left_out.is_read_from_between(found.from, last_start, up_to, reading_of(found.decoded));
    }

    fn why_read(&self, part: &Content, reading: Reading) -> ReadBecause {
        let is_stated = self.opened_for == OpenedFor::WhatItStates
            && part.only_one_decoding_is_stated
            && part.holds == Holds::AMessage
            && reading != Reading::AsWritten;
        let has_a_fault =
            reading != Reading::QuotedPrintable || part.irregular.holds_a_malformed_escape();
        if is_stated && !has_a_fault {
            ReadBecause::TheHeadersStateOnlyThis
        } else {
            ReadBecause::ItMayBeReadSoToo
        }
    }

    fn look_for_blocks(
        &mut self,
        line: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let encodings = match &self.at {
            At::Content(part) => part.encodings,
            At::ScannedAsAnObject { .. }
            | At::Start
            | At::Preface
            | At::Headers(_)
            | At::OutsideEveryPart { .. }
            | At::LeftUntilTheNextDelimiter
            | At::TheEnd => AS_WRITTEN,
        };
        if line.text.is_empty() && self.blocks.a_blank_line_changes_nothing() {
            return Ok(());
        }
        if self.binhex_file_follows && !line.text.trim_ascii().is_empty() {
            self.binhex_file_follows = false;
            self.binhex_file_starts_at(line.start, context);
        }
        let unquoted = without_marks_of_a_quoted_line(&line.text);
        let is_a_binhex_notice = is_a_binhex_notice(&self.object, unquoted)?;
        self.blocks
            .next(line, line.after(), encodings, is_a_binhex_notice);
        let read_in_more_than_one_way =
            self.line_end == LineEnd::AReturnOutOfPlace || line.leaves_bytes_out();
        if read_in_more_than_one_way
            && self.manner == Manner::EveryMailMessage
            && let Some(announced_at) = self.blocks.last_announced_of_those_open()
        {
            context.damaged_in_the_lines_at(announced_at);
        }
        self.blocks_ended(context)
    }

    fn blocks_ended(&mut self, context: &mut ModuleContext) -> Result<(), InputError> {
        for ended in self.blocks.take_ended() {
            self.block_ended(ended, context)?;
        }
        Ok(())
    }

    fn account_for_what_goes_on_after_padding(
        &mut self,
        found: ContentLeft,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        if found.decoded == Decoded::Base64 {
            for decoded in [
                Decoded::Base64StartedAgainAfterPadding,
                Decoded::Base64WithPaddingPassedOver,
            ] {
                let another = ContentLeft {
                    decoded,
                    because: ReadBecause::ItMayBeReadSoToo,
                    ..found
                };
                self.account_for(another, None, context)?;
            }
        }
        Ok(())
    }

    fn account_for(
        &mut self,
        found: ContentLeft,
        scanned: Option<AlreadyScanned>,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let is_an_object_of_its_own = scanned.is_none();
        let its_blocks_are_read_apart = found.decoded != Decoded::AsWritten
            && !found.is_a_message
            && announces_an_encoded_block(&self.object, &found)?
            && !(is_an_object_of_its_own && self.is_opened_as_mail(&found, context)?);
        let as_a_message = its_blocks_are_read_apart.then_some(ContentLeft {
            is_a_message: true,
            because: ReadBecause::ItsBlocksAreSought,
            ..found
        });
        let left = self.accounts.found(found);
        match scanned {
            Some(scanned) => {
                left.already_scanned(scanned);
                if found.because != ReadBecause::ItMayBeReadSoToo {
                    context.lines_were_scanned_in_a_part(found.lines_read());
                }
            }
            None => self.left.push_back(left),
        }
        if let Some(as_a_message) = as_a_message {
            self.left.push_back(self.accounts.found(as_a_message));
        }
        Ok(())
    }

    fn binhex_file_starts_at(&mut self, place: u64, context: &mut ModuleContext) {
        if !context.a_binhex_file_starts_at(place) {
            self.facts.note(BINHEX_FILE);
        }
    }

    fn block_ended(
        &mut self,
        ended: BlockEnded,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        match ended {
            BlockEnded::BinhexFile { starts_at } => self.binhex_file_starts_at(starts_at, context),
            BlockEnded::EncryptedText => self.facts.note(ENCRYPTED_PART),
            BlockEnded::QuotedTextNotDecoded => self
                .facts
                .note(Fact::Unsupported(Unsupported::UuencodedText)),
            BlockEnded::Damaged { announced_at } => {
                if self.manner == Manner::EveryMailMessage {
                    context.damaged_in_the_lines_at(announced_at);
                }
            }
            BlockEnded::Block { block, damaged } => {
                if self.manner == Manner::OnlyWhatIsFound && block.to <= block.from {
                    return Ok(());
                }
                if damaged && !self.is_decoded_around() {
                    context.damaged_in_the_lines_at(block.announced_at);
                }
                return self.block(block, !damaged, context);
            }
        }
        Ok(())
    }

    fn block(
        &mut self,
        block: EncodedBlock,
        whole: bool,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let found = ContentLeft {
            from: block.from,
            to: block.to,
            decoded: block.decoded,
            is_a_message: false,
            because: ReadBecause::ABlockIsAnnounced {
                at: block.announced_at,
                whole,
            },
        };
        self.note_what_was_left_out_is_read_in(&found, block.from);
        let taken_out = AlreadyScanned::in_a_part_handed_on(&self.handed_on, &found, block.from);
        let left_in_the_object_around_it =
            taken_out.is_none() && matches!(self.at, At::ScannedAsAnObject { .. });
        if left_in_the_object_around_it {
            return Ok(());
        }
        let scanned = taken_out.filter(|_| !block.has_another_reading);
        self.account_for(found, scanned, context)?;
        if block.goes_on_after_padding {
            self.account_for_what_goes_on_after_padding(found, context)?;
        }
        Ok(())
    }
}

impl UndeclaredDelimiter {
    fn on(line: &RawLine, content_before_it_ends: u64) -> Option<Self> {
        let named = line.text.strip_prefix(b"--")?.trim_ascii_end();
        let boundary = named
            .strip_suffix(b"--")
            .filter(|closed| closed.iter().any(|byte| *byte != b'-'))
            .unwrap_or(named);
        (!line.cut && !boundary.is_empty()).then(|| Self {
            boundary: boundary.to_vec(),
            starts: line.start,
            content_before_it_ends,
            ends: line.after(),
            may_be_cut_from_a_boundary: false,
        })
    }
}

impl Content {
    fn around_the_parts(from: u64, encodings: Encodings) -> Option<Self> {
        let decoded = Encodings {
            as_written: false,
            ..encodings
        };
        encodings
            .is_encoded()
            .then(|| Self::starting(from, decoded, Holds::AFile))
    }

    fn stated_with(self, facts: Vec<Fact>) -> Self {
        Self { facts, ..self }
    }

    fn starting(from: u64, encodings: Encodings, holds: Holds) -> Self {
        Self {
            from,
            first_text: None,
            encodings,
            irregular: Irregular::default(),
            holds,
            after_an_encoding_it_states: false,
            stands: Stands::InTheTextOfTheObject,
            facts: Vec::new(),
            only_one_decoding_is_stated: encodings.base64 != encodings.quoted_printable
                && !encodings.as_written,
            is_read_where_it_stands: false,
            base64: Base64::AsStated,
            elsewhere: None,
        }
    }

    fn elsewhere_too(&mut self) -> &mut StartsElsewhere {
        self.elsewhere.get_or_insert_default()
    }

    fn header_above(&self) -> HeaderAbove {
        self.elsewhere
            .as_ref()
            .map_or(HeaderAbove::Ended, |elsewhere| elsewhere.header_above)
    }

    fn base64_may_start_at_another_place(&mut self) {
        self.base64 = match self.base64 {
            Base64::BesideANumberOfBits => Base64::BesideANumberOfBitsFromAnotherPlace,
            Base64::WhereSomeReadersDecode => Base64::WhereSomeReadersDecodeFromAnotherPlace,
            already => already,
        };
    }
}

impl Facts {
    fn note(&mut self, fact: Fact) {
        if !self.noted.contains(&fact) {
            self.noted.push(fact);
        }
    }

    fn next(&mut self) -> Option<Fact> {
        let fact = self.noted.get(self.handed_on).copied()?;
        self.handed_on = self.handed_on.saturating_add(1);
        Some(fact)
    }
}
