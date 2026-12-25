use std::cell::OnceCell;
use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::mail::accounts::{Accounts, AlreadyScanned, Unaccounted};
use crate::mail::content_left::{
    Base64UpToItsPadding, ContentLeft, Decoded, Irregular, MailInIt, announces_an_encoded_block,
    first_line_of, what_only_decoding_shows,
};
use crate::mail::decoded_text::{DecodedLast, DecodedText};
use crate::mail::encoded_blocks::{
    BlockEnded, BlockSearch, EncodedBlock, starts_a_block, without_marks_of_a_quoted_line,
};
use crate::mail::generous_headers::{
    AS_WRITTEN, BINHEX_FILE, ENCRYPTED_PART, Encodings, HeadersRead, Stated, StatedType,
    changes_how_what_follows_is_read, has_blanks_before_its_colon, is_a_content_header,
    is_a_header, states_an_encoding,
};
use crate::mail::handed_on::{HandedOn, Reading};
use crate::mail::line_work::{charge_a_header_line, charge_a_part};
use crate::mail::lines::{LineReader, RawLine, Reading as Pass, charge_work_on};
use crate::mail::mailbox_separator::{MAILBOX_SEPARATOR, is_dated_as_a_mailbox_separator};
use crate::mail::marker_lines::is_a_binhex_notice;
use crate::mail::open_sections::{
    Closed, Delimiter, DelimiterKind, OpenSections, ReadBy, SectionStated, starts_a_part_of,
};
use crate::mail::typed_bounces::LineTyping;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::{Object, ReadingCharged, Regenerable};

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
    read_as: ReadAs,
    first_separator: Option<u64>,
    undeclared: Option<UndeclaredDelimiter>,
    texts_with_other_blocks: VecDeque<(ContentLeft, bool)>,
    blocks_of_a_text: Option<Box<Self>>,
}

struct UndeclaredDelimiter {
    boundary: Vec<u8>,
    starts: u64,
    content_before_it_ends: u64,
    ends: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAs {
    AMailbox { some_text_goes_on: bool },
    OneMessage,
    TheBlocksOfAText { each_starts_as_written_too: bool },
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
    past_a_separator: Option<u64>,
    base64: Base64UpToItsPadding,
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
        Self {
            lines: LineReader::new(&object, 0, object.length(), Pass::Again),
            object,
            handed_on,
            memory,
            decoded_last: OnceCell::new(),
            deepest_level,
            accounts: Accounts::default(),
            sections: OpenSections::default(),
            at: At::Start,
            blocks: BlockSearch::default(),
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
            read_as: ReadAs::AMailbox {
                some_text_goes_on: false,
            },
            first_separator: None,
            undeclared: None,
            texts_with_other_blocks: VecDeque::new(),
            blocks_of_a_text: None,
        }
    }

    fn of_the_blocks_in(
        text: &Object<'o>,
        each_starts_as_written_too: bool,
        memory: &BoundedMemory,
        context: &ModuleContext,
    ) -> Self {
        Self {
            at: At::Content(Content::starting(0, AS_WRITTEN, Holds::TextOfTheFileItself)),
            blocks: BlockSearch::going_on_past_damage(),
            read_as: ReadAs::TheBlocksOfAText {
                each_starts_as_written_too,
            },
            ..Self::new(text, HandedOn::within(memory), memory.clone(), 0, context)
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
            if self.accounts.any_was_forgotten() {
                self.reached(Limit::DamagedStructure, context);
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
            if let Some(blocks) = &mut self.blocks_of_a_text {
                if let Some(output) = blocks.next(context)? {
                    return Ok(Some(output));
                }
                self.blocks_of_a_text = None;
            }
            if let Some(text) = self.texts_with_other_blocks.pop_front() {
                let blocks = self.blocks_of(text, context);
                self.blocks_of_a_text =
                    contained_beyond_the_reference(FoundBy::DebarAlone, blocks, context)?;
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
        let bytes = if left.decoded == Decoded::AsWritten {
            PartBytes::Window {
                offset: left.from,
                length: left.to.saturating_sub(left.from),
            }
        } else {
            PartBytes::Regenerable(Box::new(self.decoded_as_it_is_read(*left)?))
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

    fn blocks_of(
        &self,
        (text, each_starts_as_written_too): (ContentLeft, bool),
        context: &ModuleContext,
    ) -> Result<Box<Self>, ModuleError> {
        let decoded = self.decoded_as_it_is_read(text)?;
        let reading_charged =
            ReadingCharged::within(&self.memory, decoded.most_reading_state_bytes())
                .ok_or(ModuleError::Store(StoreError::Refused(Limit::ExtraSize)))?;
        let decoded = Object::regenerable(
            Box::new(decoded),
            self.object.work().clone(),
            reading_charged,
        );
        Ok(Box::new(Self::of_the_blocks_in(
            &decoded,
            each_starts_as_written_too,
            &self.memory,
            context,
        )))
    }

    fn typed_as_mail(
        &self,
        left: &ContentLeft,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let first_line = first_line_of(&self.object, left)?;
        self.line_typed_as_mail(&first_line, context)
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
            let closed = self.sections.close_every_one();
            self.name_the_sections_never_read(&closed, context);
            self.at = At::TheEnd;
            if self.read_as
                == (ReadAs::AMailbox {
                    some_text_goes_on: true,
                })
            {
                self.read_as_one_message();
            }
            return Ok(());
        };
        self.read_up_to = self.lines.position();
        if matches!(self.at, At::Headers(_)) {
            charge_a_header_line(&self.object, line.text.len())?;
        }
        let previous_ended_by = std::mem::replace(&mut self.previous_ended_by, line.ended_by);
        if line.text.is_empty() && previous_ended_by == b"\r" && line.ended_by == b"\r\n" {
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
        } else {
            if !matches!(self.read_as, ReadAs::TheBlocksOfAText { .. }) {
                self.a_line(&line, context)?;
            }
            if self.read_as != ReadAs::OneMessage {
                self.look_for_blocks(&line, context)?;
            }
            self.after_a_blank_line = line.text.trim_ascii().is_empty();
        }
        self.previous_ends = line.ends;
        Ok(())
    }

    fn goes_on(&mut self, line: &RawLine) {
        if self.read_as != ReadAs::OneMessage {
            self.blocks.goes_on(line);
        }
        let read_as = self.read_as;
        match &mut self.at {
            At::Headers(headers) => headers.read.goes_on(&line.text),
            At::Content(content)
            | At::OutsideEveryPart {
                encoded: Some(content),
                ..
            } => content.note(line, read_as),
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
            BrokenOff::AtTheLineBefore => is_a_header(&line.text),
            BrokenOff::BeforeTheNextBlankLine => {
                changes_how_what_follows_is_read(&line.text, &self.memory)
            }
        };
        if goes_on_after_all {
            self.reached(Limit::DamagedStructure, context);
        }
        if let Some(possible) = self.possible_message {
            if is_a_content_header(&line.text) {
                self.possible_message = None;
                self.reached(Limit::DamagedStructure, context);
                self.another_message(possible, context)?;
            } else if !is_a_header(&line.text) && !matches!(line.text.first(), Some(b' ' | b'\t')) {
                self.possible_message = None;
            }
        }
        if let Some((delimiter, before)) = self.uncertain.take() {
            if is_a_header(&line.text) {
                self.reached(Limit::DamagedStructure, context);
                self.delimiter_reached(delimiter.starting_a_part(), before, line.start, context)?;
            } else if delimiter.kind == DelimiterKind::Closes {
                self.delimiter_reached(delimiter, before, line.start, context)?;
                if let At::OutsideEveryPart { after, .. } = &mut self.at {
                    *after = After::AnUncertainDelimiter;
                }
            } else {
                self.reached(Limit::DamagedStructure, context);
            }
        }
        if line.text.is_empty() {
            return self.within_what_is_open(line, context);
        }
        if let Some(delimiter) = self.sections.delimiter(line, &self.object)? {
            if self.sections.read_by(delimiter) == ReadBy::SomeReaders && delimiter.certain {
                self.reached(Limit::DamagedStructure, context);
            }
            if delimiter.certain {
                return self.delimiter_reached(delimiter, line.start, self.read_up_to, context);
            }
            self.uncertain = Some((delimiter, line.start));
        }
        if self.goes_on_as_data_past_any_text()
            && is_a_content_header(&line.text)
            && let Some(delimiter) = self
                .undeclared
                .take_if(|delimiter| delimiter.ends == line.start)
        {
            if self.read_as == ReadAs::OneMessage && self.first_separator.is_some() {
                self.base64_ended_past_a_separator(&delimiter, context)?;
                return self.within_what_is_open(line, context);
            }
            return self.part_behind(delimiter, line, context);
        }
        if let Some(delimiter) = UndeclaredDelimiter::on(line, self.previous_ends) {
            self.undeclared = Some(delimiter);
        }
        if self.first_line != FirstLine::OfAMessage && line.text.starts_with(MAILBOX_SEPARATOR) {
            let in_headers = matches!(self.at, At::Start | At::Headers(_));
            let here = PossibleMessage {
                starts: line.start,
                content_before_it_ends: self.previous_ends,
            };
            let begins_a_message = self.after_a_blank_line || !in_headers;
            if self.read_as == ReadAs::OneMessage {
                if begins_a_message {
                    self.goes_past_a_separator(line.start, context)?;
                }
            } else if is_dated_as_a_mailbox_separator(&line.text) {
                if begins_a_message {
                    self.another_message(here, context)?;
                }
            } else if self.after_a_blank_line && !in_headers {
                self.possible_message = Some(here);
            }
        }
        self.within_what_is_open(line, context)
    }

    fn base64_ended_past_a_separator(
        &mut self,
        delimiter: &UndeclaredDelimiter,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let read_on = match &self.at {
            At::Content(part)
                if part.encodings.quoted_printable || part.holds == Holds::AMessage =>
            {
                let mut read_on = part.clone();
                read_on.encodings.base64 = false;
                Some(read_on)
            }
            _ => None,
        };
        if let At::Content(part) = &mut self.at {
            part.encodings.quoted_printable = false;
            part.encodings.as_written = false;
        }
        self.end_what_is_open(delimiter.starts, delimiter.content_before_it_ends, context)?;
        self.at = read_on.map_or(At::LeftUntilTheNextDelimiter, At::Content);
        Ok(())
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

    fn part_behind(
        &mut self,
        delimiter: UndeclaredDelimiter,
        header: &RawLine,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        self.reached(Limit::DamagedStructure, context);
        self.end_what_is_open(delimiter.starts, delimiter.content_before_it_ends, context)?;
        let level = self
            .sections
            .go_on_between_undeclared_delimiters(delimiter.boundary, &self.memory);
        self.at =
            At::Headers(self.headers(HeadersOf::APart, level.saturating_add(1), header.start));
        self.within_what_is_open(header, context)
    }

    fn goes_past_a_separator(
        &mut self,
        separator: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        self.first_separator.get_or_insert(separator);
        if let At::Content(content)
        | At::OutsideEveryPart {
            encoded: Some(content),
            ..
        } = &mut self.at
        {
            content.past_a_separator.get_or_insert(separator);
        }
        if !self.some_text_may_go_on() {
            self.end_what_is_open(separator, separator, context)?;
            self.at = At::TheEnd;
        }
        Ok(())
    }

    fn some_text_may_go_on(&self) -> bool {
        self.sections.any_part_may_follow()
            || matches!(self.at, At::Headers(_))
            || matches!(&self.at, At::Content(body)
                if body.holds == Holds::AMessage
                    || body.encodings.quoted_printable
                    || (body.encodings.base64 && body.base64.ended_at.is_none()))
    }

    fn read_as_one_message(&mut self) {
        self.lines = LineReader::new(&self.object, 0, self.object.length(), Pass::Again);
        self.sections = OpenSections::default();
        self.at = At::Start;
        self.blocks = BlockSearch::default();
        self.read_up_to = 0;
        self.previous_ends = 0;
        self.previous_ended_by = b"";
        self.line_end = LineEnd::LikeTheOneBefore;
        self.after_a_cut = false;
        self.after_a_blank_line = true;
        self.first_line = FirstLine::OfAMessage;
        self.uncertain = None;
        self.headers_broken_off = BrokenOff::No;
        self.possible_message = None;
        self.undeclared = None;
        self.read_as = ReadAs::OneMessage;
    }

    fn reached(&self, limit: Limit, context: &mut ModuleContext) {
        let leaves_nothing_out = match self.read_as {
            ReadAs::AMailbox { .. } => false,
            ReadAs::TheBlocksOfAText {
                each_starts_as_written_too,
            } => each_starts_as_written_too && limit == Limit::DamagedStructure,
            ReadAs::OneMessage => self.first_separator.is_none(),
        };
        if !leaves_nothing_out {
            context.reached_silently(limit);
        }
    }

    fn name_the_sections_never_read(&self, closed: &[Closed], context: &mut ModuleContext) {
        if closed.contains(&Closed::WithItsDelimiterNeverSeen) {
            self.reached(Limit::DamagedStructure, context);
        }
    }

    fn another_message(
        &mut self,
        message: PossibleMessage,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        if self.first_separator.is_none() {
            self.first_separator = Some(message.starts);
            self.read_as = ReadAs::AMailbox {
                some_text_goes_on: self.some_text_may_go_on(),
            };
        }
        self.end_what_is_open(message.starts, message.content_before_it_ends, context)?;
        let closed = self.sections.another_message();
        self.name_the_sections_never_read(&closed, context);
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
                part.note(line, self.read_as);
                if part.holds == Holds::AReport && !blank {
                    let goes_on =
                        is_a_header(&line.text) || matches!(line.text.first(), Some(b' ' | b'\t'));
                    if part.after_an_encoding_it_states && !goes_on {
                        self.reached(Limit::DamagedStructure, context);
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
                    self.reached(Limit::DamagedStructure, context);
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
        if after != After::Text && is_a_content_header(&line.text) {
            if after == After::AnUndeclaredDelimiter
                && let Some(delimiter) = self.undeclared.take()
            {
                self.at = At::OutsideEveryPart { after, encoded };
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
                self.reached(Limit::DamagedStructure, context);
            }
            self.sections.text_before_a_delimiter();
        }
        if let Some(text) = &mut encoded {
            text.note(line, self.read_as);
            if !blank {
                text.first_text.get_or_insert(line.start);
            }
        }
        self.at = At::OutsideEveryPart {
            encoded,
            after: if blank {
                after
            } else if line.text.starts_with(b"--") {
                After::AnUndeclaredDelimiter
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
        let passed_over = headers.line_that_is_no_header.take();
        if !is_a_header(text)
            && let Some(first) = passed_over
        {
            self.headers_ended(headers, first.start, context)?;
            self.a_line(&first, context)?;
            self.a_line(line, context)?;
            if !text.trim_ascii().is_empty() {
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
        if line.leaves_bytes_out() {
            self.reached(Limit::DamagedStructure, context);
        }
        let continues = matches!(text.first(), Some(b' ' | b'\t'));
        let ended_at = headers.ended_by_blanks_at.take();
        let may_be_a_delimiter =
            continues && headers.read.any_line() && text.trim_ascii_start().starts_with(b"--");
        if may_be_a_delimiter {
            headers.read.finish_the_header();
        }
        let goes_on = continues
            && headers.read.any_line()
            && !(may_be_a_delimiter && starts_a_part_of(line, headers.read.boundaries()));
        charge_work_on(&self.object, headers.read.boundaries().take_work_in_bytes())?;
        if !goes_on && has_blanks_before_its_colon(text) && headers.read.states_an_encoding() {
            self.reached(Limit::DamagedStructure, context);
        }
        if goes_on {
            headers.read.goes_on(text);
        } else if is_a_header(text) {
            headers.read.starts(text);
        } else {
            if ended_at.is_none() && headers.read.states_nothing_yet() && !starts_a_block(text) {
                if self.first_line == FirstLine::ASeparator && headers.of == HeadersOf::TheFile {
                    self.reached(Limit::DamagedStructure, context);
                }
                headers.line_that_is_no_header = Some(line.clone());
                self.at = At::Headers(headers);
                return Ok(());
            }
            if ended_at.is_none() && headers.read.states_an_encoding() {
                self.reached(Limit::DamagedStructure, context);
            }
            self.headers_ended(headers, ended_at.unwrap_or(line.start), context)?;
            self.a_line(line, context)?;
            if !starts_a_block(text) {
                self.headers_broken_off = BrokenOff::AtTheLineBefore;
            }
            return Ok(());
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
            ..
        } = *headers;
        if self.first_line == FirstLine::ASeparator
            && of == HeadersOf::TheFile
            && !read.any_header_of_mail()
        {
            self.reached(Limit::DamagedStructure, context);
        }
        let stated = read.finished();
        for fact in &stated.facts {
            self.facts.note(*fact);
        }
        for limit in &stated.limits {
            self.reached(*limit, context);
        }
        let is_a_message = stated.says_it_is(StatedType::Message)
            || (of == HeadersOf::APartThatIsAMessage && stated.says_no_type());
        let states_a_section = stated.says_it_is(StatedType::Multipart)
            || stated.says_it_is(StatedType::MultipartOfMessages);
        self.at = if stated.boundaries.is_empty() {
            if is_a_message {
                if states_a_section {
                    self.reached(Limit::DamagedStructure, context);
                }
                self.attached_message(stated.readings_within(within), level, from, context)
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
                At::Content(Content::starting(
                    from,
                    stated.readings_within(within),
                    holds,
                ))
            }
        } else {
            self.section(stated, within, level, from, is_a_message, context)
        };
        Ok(())
    }

    fn headers(&self, of: HeadersOf, level: u32, from: u64) -> Box<Headers> {
        Box::new(Headers {
            read: HeadersRead::within(&self.memory),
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
        })
    }

    fn attached_message(
        &self,
        encodings: Encodings,
        level: u32,
        from: u64,
        context: &mut ModuleContext,
    ) -> At {
        if encodings.is_encoded() {
            return At::Content(Content::starting(from, encodings, Holds::AMessage));
        }
        let level = level.saturating_add(1);
        if level > self.deepest_level {
            self.reached(Limit::DeepestLevel, context);
            return At::LeftUntilTheNextDelimiter;
        }
        At::Headers(self.headers(HeadersOf::AnAttachedMessage, level, from))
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
            self.reached(Limit::DeepestLevel, context);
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
            self.reached(Limit::DamagedStructure, context);
        }
        let encodings = stated.readings_within(within);
        self.sections
            .open(stated.boundaries, kind_of_section, level, encodings);
        if is_a_message {
            At::Headers(self.headers(HeadersOf::AnAttachedMessage, level, from))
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
            self.reached(Limit::DamagedStructure, context);
        }
        self.end_what_is_open(starts, starts.min(self.previous_ends), context)?;
        let closed = self.sections.reached(delimiter);
        self.name_the_sections_never_read(&closed, context);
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
            At::Headers(headers) => {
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
        if self.read_as == ReadAs::OneMessage {
            if self.first_separator.is_none_or(|separator| to <= separator) {
                return Ok(());
            }
            if let Some(separator) = part.past_a_separator {
                return self.text_past_a_separator(part, separator, to, context);
            }
        }
        if part.holds == Holds::ASectionWithoutABoundary {
            self.reached(Limit::DamagedStructure, context);
        }
        for (stated, reading, decoded) in [
            (
                part.encodings.as_written,
                Reading::AsWritten,
                Decoded::AsWritten,
            ),
            (part.encodings.base64, Reading::Base64, Decoded::Base64),
            (
                part.encodings.quoted_printable,
                Reading::QuotedPrintable,
                Decoded::QuotedPrintable,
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
                mail_in_it: MailInIt::IsOpened,
            };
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
        Ok(())
    }

    fn text_past_a_separator(
        &mut self,
        part: &Content,
        separator: u64,
        to: u64,
        context: &ModuleContext,
    ) -> Result<(), InputError> {
        let is_a_message = part.holds == Holds::AMessage;
        let base64_ends = part.base64.ended_at.unwrap_or(to).min(to);
        let begins_past_a_separator = self.first_separator.is_some_and(|first| first < part.from);
        if part.encodings.base64 && (begins_past_a_separator || separator < base64_ends) {
            self.account_for(
                ContentLeft {
                    from: part.from,
                    to: base64_ends,
                    decoded: Decoded::Base64WithPaddingPassedOver,
                    is_a_message,
                    mail_in_it: MailInIt::IsOpened,
                },
                None,
                context,
            )?;
        }
        if separator >= to {
            return Ok(());
        }
        let sent_as_it_is = is_a_message && part.encodings.as_written;
        if !part.encodings.quoted_printable && !sent_as_it_is {
            return Ok(());
        }
        let whole = ContentLeft {
            from: part.from,
            to,
            decoded: if part.encodings.quoted_printable {
                Decoded::QuotedPrintable
            } else {
                Decoded::AsWritten
            },
            is_a_message,
            mail_in_it: MailInIt::IsOpened,
        };
        if is_a_message {
            return self.account_for(whole, None, context);
        }
        let only_decoding_shows = what_only_decoding_shows(&self.object, &whole)?;
        let is_typed_as_mail = self.typed_as_mail(&whole, context)?;
        if only_decoding_shows.blocks && !is_typed_as_mail {
            self.texts_with_other_blocks
                .push_back((whole, !only_decoding_shows.starts_of_blocks));
        }
        self.left.push_back(self.accounts.found(ContentLeft {
            mail_in_it: if is_typed_as_mail || only_decoding_shows.content_headers {
                MailInIt::IsOpened
            } else {
                MailInIt::WasOpenedAsItIsWritten
            },
            ..whole
        }));
        Ok(())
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
        let unquoted = without_marks_of_a_quoted_line(&line.text);
        let is_a_binhex_notice = is_a_binhex_notice(&self.object, unquoted)?;
        self.blocks
            .next(line, line.after(), encodings, is_a_binhex_notice);
        let read_in_more_than_one_way =
            self.line_end == LineEnd::AReturnOutOfPlace || line.leaves_bytes_out();
        if read_in_more_than_one_way && self.blocks.any_block_is_open() {
            self.reached(Limit::DamagedStructure, context);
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
        context: &ModuleContext,
    ) -> Result<(), InputError> {
        if found.decoded == Decoded::Base64 {
            for decoded in [
                Decoded::Base64StartedAgainAfterPadding,
                Decoded::Base64WithPaddingPassedOver,
            ] {
                self.account_for(ContentLeft { decoded, ..found }, None, context)?;
            }
        }
        Ok(())
    }

    fn account_for(
        &mut self,
        found: ContentLeft,
        scanned: Option<AlreadyScanned>,
        context: &ModuleContext,
    ) -> Result<(), InputError> {
        let left = self.accounts.found(found);
        let is_an_object_of_its_own = scanned.is_none();
        match scanned {
            Some(scanned) => left.already_scanned(scanned),
            None => self.left.push_back(left),
        }
        let its_lines_are_searched_here = found.decoded == Decoded::AsWritten;
        if its_lines_are_searched_here
            || found.is_a_message
            || !announces_an_encoded_block(&self.object, &found)?
        {
            return Ok(());
        }
        let opened_as_the_mail_it_is_typed_as =
            is_an_object_of_its_own && self.typed_as_mail(&found, context)?;
        if !opened_as_the_mail_it_is_typed_as {
            self.left.push_back(self.accounts.found(ContentLeft {
                is_a_message: true,
                ..found
            }));
        }
        Ok(())
    }

    fn block_ended(
        &mut self,
        ended: BlockEnded,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        match ended {
            BlockEnded::BinhexFile => self.facts.note(BINHEX_FILE),
            BlockEnded::EncryptedText => self.facts.note(ENCRYPTED_PART),
            BlockEnded::QuotedTextNotDecoded => self
                .facts
                .note(Fact::Unsupported(Unsupported::UuencodedText)),
            BlockEnded::Damaged => self.reached(Limit::DamagedStructure, context),
            BlockEnded::Block { block, damaged } => {
                if damaged {
                    self.reached(Limit::DamagedStructure, context);
                }
                return self.block(block, context);
            }
        }
        Ok(())
    }

    fn block(&mut self, block: EncodedBlock, context: &ModuleContext) -> Result<(), InputError> {
        let found = ContentLeft {
            from: block.from,
            to: block.to,
            decoded: block.decoded,
            is_a_message: false,
            mail_in_it: MailInIt::IsOpened,
        };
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
        let boundary = named.strip_suffix(b"--").unwrap_or(named);
        (!line.cut && !boundary.is_empty()).then(|| Self {
            boundary: boundary.to_vec(),
            starts: line.start,
            content_before_it_ends,
            ends: line.after(),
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

    fn starting(from: u64, encodings: Encodings, holds: Holds) -> Self {
        Self {
            from,
            first_text: None,
            encodings,
            irregular: Irregular::default(),
            holds,
            after_an_encoding_it_states: false,
            past_a_separator: None,
            base64: Base64UpToItsPadding::default(),
        }
    }

    fn note(&mut self, line: &RawLine, read_as: ReadAs) {
        if read_as == ReadAs::OneMessage && self.encodings.base64 {
            self.base64.goes_on(line);
        }
        self.irregular.note(line);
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
