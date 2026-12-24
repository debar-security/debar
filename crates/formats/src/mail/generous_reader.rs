use std::collections::VecDeque;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::mail::accounts::{Accounts, AlreadyScanned, Unaccounted};
use crate::mail::content_left::{
    BlocksSearchedFor, ContentLeft, Decoded, Irregular, announces_an_encoded_block, decode,
    first_line_of,
};
use crate::mail::encoded_blocks::{
    BlockEnded, BlockSearch, EncodedBlock, starts_a_block, without_marks_of_a_quoted_line,
};
use crate::mail::generous_headers::{
    BINHEX_FILE, ENCRYPTED_PART, Encodings, HeadersRead, Stated, StatedType,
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
use crate::mail::stated_boundaries::Boundaries;
use crate::mail::typed_bounces::LineTyping;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::Object;

const WORK_OF_READING_A_LINE_AGAIN_IN_BYTES: usize = 8;
const WORK_OF_READING_WHAT_HEADERS_STATE_IN_BYTES: usize = 384;
const COMMUNIGATE_PREFIX: &[u8] = b"P I ";
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

pub struct GenerousReader<'o> {
    object: Object<'o>,
    lines: LineReader<'o>,
    handed_on: HandedOn,
    memory: BoundedMemory,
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
    the_file_as_one_message: AsOneMessage,
    interrupted_by_a_separator: OpenSections,
    undeclared: Option<UndeclaredDelimiter>,
}

struct UndeclaredDelimiter {
    boundary: Vec<u8>,
    starts: u64,
    content_before_it_ends: u64,
    ends: u64,
}

enum AsOneMessage {
    NoOtherHasBegun,
    GoesOnPastASeparator(OneMessage),
    HoldsNothingMore,
}

struct OneMessage {
    body: Content,
    base64_ends: Option<u64>,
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

const AS_WRITTEN: Encodings = Encodings {
    as_written: true,
    base64: false,
    quoted_printable: false,
};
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

struct Content {
    from: u64,
    first_text: Option<u64>,
    encodings: Encodings,
    irregular: Irregular,
    holds: Holds,
    after_an_encoding_it_states: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    AFile,
    AReport,
    AMessage,
    TextOfTheFileItself,
    ASectionWithoutABoundary,
    TheFileAsOneMessage,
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
            the_file_as_one_message: AsOneMessage::NoOtherHasBegun,
            interrupted_by_a_separator: OpenSections::default(),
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
        let bytes = if left.decoded == Decoded::AsWritten {
            PartBytes::Window {
                offset: left.from,
                length: left.to.saturating_sub(left.from),
            }
        } else {
            let mut production = context.produce_beyond_the_reference()?;
            decode(&self.object, left, production.as_mut())?;
            PartBytes::Kept(production.finished())
        };
        Ok(Part {
            bytes,
            role: PartRole::Child {
                kind,
                found_by: FoundBy::DebarAlone,
            },
        })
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
            name_the_sections_never_read(&closed, context);
            self.at = At::TheEnd;
            return self.end_the_file_as_one_message(end, context);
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
        if !self.after_a_cut
            && self
                .interrupted_by_a_separator
                .delimiter(&line, &self.object)?
                .is_some()
        {
            let of_the_message_it_stands_in = self
                .sections
                .delimiter(&line, &self.object)?
                .is_some_and(|delimiter| self.sections.states_in_its_last_message(delimiter));
            if !of_the_message_it_stands_in {
                context.reached_silently(Limit::DamagedStructure);
            }
            self.end_the_file_as_one_message(self.previous_ends, context)?;
        }
        if let AsOneMessage::GoesOnPastASeparator(message) = &mut self.the_file_as_one_message {
            charge_work_on(&self.object, line.text.len())?;
            message.goes_on(&line);
        }
        let goes_on = std::mem::replace(&mut self.after_a_cut, line.cut);
        if goes_on {
            self.goes_on(&line);
        } else {
            self.a_line(&line, context)?;
            self.look_for_blocks(&line, context)?;
            self.after_a_blank_line = line.text.trim_ascii().is_empty();
        }
        self.previous_ends = line.ends;
        Ok(())
    }

    fn goes_on(&mut self, line: &RawLine) {
        self.blocks.goes_on(line);
        match &mut self.at {
            At::Headers(headers) => headers.read.goes_on(&line.text),
            At::Content(content) => {
                content.irregular.note(line);
            }
            At::OutsideEveryPart {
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
            BrokenOff::AtTheLineBefore => is_a_header(&line.text),
            BrokenOff::BeforeTheNextBlankLine => {
                changes_how_what_follows_is_read(&line.text, &self.memory)
            }
        };
        if goes_on_after_all {
            context.reached_silently(Limit::DamagedStructure);
        }
        if let Some(possible) = self.possible_message {
            if is_a_content_header(&line.text) {
                self.possible_message = None;
                context.reached_silently(Limit::DamagedStructure);
                self.another_message(possible, context)?;
            } else if !is_a_header(&line.text) && !matches!(line.text.first(), Some(b' ' | b'\t')) {
                self.possible_message = None;
            }
        }
        if let Some((delimiter, before)) = self.uncertain.take() {
            if is_a_header(&line.text) {
                context.reached_silently(Limit::DamagedStructure);
                self.reached(delimiter.starting_a_part(), before, line.start, context)?;
            } else if delimiter.kind == DelimiterKind::Closes {
                self.reached(delimiter, before, line.start, context)?;
                if let At::OutsideEveryPart { after, .. } = &mut self.at {
                    *after = After::AnUncertainDelimiter;
                }
            } else {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
        if let Some(delimiter) = self.sections.delimiter(line, &self.object)? {
            if self.sections.read_by(delimiter) == ReadBy::SomeReaders && delimiter.certain {
                context.reached_silently(Limit::DamagedStructure);
            }
            if delimiter.certain {
                return self.reached(delimiter, line.start, self.read_up_to, context);
            }
            self.uncertain = Some((delimiter, line.start));
        }
        if self.goes_on_as_data_past_any_text()
            && is_a_content_header(&line.text)
            && let Some(delimiter) = self
                .undeclared
                .take_if(|delimiter| delimiter.ends == line.start)
        {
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
            if is_dated_as_a_mailbox_separator(&line.text) {
                if self.after_a_blank_line || !in_headers {
                    let may_go_on =
                        self.sections.any_part_may_follow() && self.within_encoded_content();
                    if may_go_on {
                        self.interrupted_by_a_separator
                            .watch_for_the_delimiters_of(&self.sections, &self.memory);
                    }
                    if self.interrupted_by_a_separator.any_boundary_did_not_fit()
                        || (may_go_on && !self.after_a_blank_line)
                    {
                        context.reached_silently(Limit::DamagedStructure);
                    }
                    self.another_message(here, context)?;
                }
            } else if self.after_a_blank_line && !in_headers {
                self.possible_message = Some(here);
            }
        }
        self.within_what_is_open(line, context)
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
        context.reached_silently(Limit::DamagedStructure);
        self.end_what_is_open(delimiter.starts, delimiter.content_before_it_ends, context)?;
        let around = self
            .sections
            .innermost()
            .map(|section| (section.level, section.encodings));
        let (level, encodings) = around.unwrap_or_default();
        let mut boundaries = Boundaries::within(&self.memory);
        boundaries.add(delimiter.boundary);
        self.sections
            .go_on_between_undeclared_delimiters(boundaries, level, encodings);
        self.at =
            At::Headers(self.headers(HeadersOf::APart, level.saturating_add(1), header.start));
        self.within_what_is_open(header, context)
    }

    fn within_encoded_content(&self) -> bool {
        matches!(&self.at, At::Content(part)
            if part.encodings.base64 || part.encodings.quoted_printable)
    }

    fn another_message(
        &mut self,
        message: PossibleMessage,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        if matches!(self.the_file_as_one_message, AsOneMessage::NoOtherHasBegun) {
            self.the_file_as_one_message = self.body_that_goes_on_past(message);
        }
        self.end_what_is_open(message.starts, message.content_before_it_ends, context)?;
        let closed = self.sections.another_message();
        name_the_sections_never_read(&closed, context);
        self.at = At::Headers(self.headers(HeadersOf::TheFile, 0, message.starts));
        Ok(())
    }

    fn end_the_file_as_one_message(
        &mut self,
        end: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let as_one_message = std::mem::replace(
            &mut self.the_file_as_one_message,
            AsOneMessage::HoldsNothingMore,
        );
        let AsOneMessage::GoesOnPastASeparator(OneMessage { body, base64_ends }) = as_one_message
        else {
            return Ok(());
        };
        for (encodings, to) in [
            (
                Encodings {
                    quoted_printable: false,
                    ..body.encodings
                },
                base64_ends.unwrap_or(end),
            ),
            (
                Encodings {
                    base64: false,
                    ..body.encodings
                },
                end,
            ),
        ] {
            self.content_ended(&Content { encodings, ..body }, to, context)?;
        }
        Ok(())
    }

    fn body_that_goes_on_past(&self, separator: PossibleMessage) -> AsOneMessage {
        match &self.at {
            At::Content(body) => {
                let encodings = Encodings {
                    as_written: false,
                    base64: body.encodings.base64 && !body.irregular.holds_padding(),
                    quoted_printable: body.encodings.quoted_printable,
                };
                if !encodings.is_encoded() {
                    return AsOneMessage::HoldsNothingMore;
                }
                AsOneMessage::GoesOnPastASeparator(OneMessage {
                    body: Content {
                        first_text: body.first_text.or(Some(separator.starts)),
                        encodings,
                        holds: match body.holds {
                            Holds::AMessage => Holds::AMessage,
                            Holds::AFile
                            | Holds::AReport
                            | Holds::TextOfTheFileItself
                            | Holds::ASectionWithoutABoundary
                            | Holds::TheFileAsOneMessage => Holds::TheFileAsOneMessage,
                        },
                        ..*body
                    },
                    base64_ends: None,
                })
            }
            At::Start
            | At::Preface
            | At::Headers(_)
            | At::OutsideEveryPart { .. }
            | At::ScannedAsAnObject { .. }
            | At::LeftUntilTheNextDelimiter
            | At::TheEnd => AsOneMessage::HoldsNothingMore,
        }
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
                part.irregular.note(line);
                if part.holds == Holds::AReport && !blank {
                    let goes_on =
                        is_a_header(&line.text) || matches!(line.text.first(), Some(b' ' | b'\t'));
                    if part.after_an_encoding_it_states && !goes_on {
                        context.reached_silently(Limit::DamagedStructure);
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
                    context.reached_silently(Limit::DamagedStructure);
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
                context.reached_silently(Limit::DamagedStructure);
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
            context.reached_silently(Limit::DamagedStructure);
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
            context.reached_silently(Limit::DamagedStructure);
        }
        if goes_on {
            headers.read.goes_on(text);
        } else if is_a_header(text) {
            headers.read.starts(text);
        } else {
            if ended_at.is_none() && headers.read.states_nothing_yet() && !starts_a_block(text) {
                if self.first_line == FirstLine::ASeparator && headers.of == HeadersOf::TheFile {
                    context.reached_silently(Limit::DamagedStructure);
                }
                headers.line_that_is_no_header = Some(line.clone());
                self.at = At::Headers(headers);
                return Ok(());
            }
            if ended_at.is_none() && headers.read.states_an_encoding() {
                context.reached_silently(Limit::DamagedStructure);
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
            context.reached_silently(Limit::DamagedStructure);
        }
        let stated = read.finished();
        for fact in &stated.facts {
            self.facts.note(*fact);
        }
        for limit in &stated.limits {
            context.reached_silently(*limit);
        }
        let is_a_message = stated.says_it_is(StatedType::Message)
            || (of == HeadersOf::APartThatIsAMessage && stated.says_no_type());
        let states_a_section = stated.says_it_is(StatedType::Multipart)
            || stated.says_it_is(StatedType::MultipartOfMessages);
        self.at = if stated.boundaries.is_empty() {
            if is_a_message {
                if states_a_section {
                    context.reached_silently(Limit::DamagedStructure);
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
            context.reached_silently(Limit::DeepestLevel);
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
            context.reached_silently(Limit::DamagedStructure);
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

    fn reached(
        &mut self,
        delimiter: Delimiter,
        starts: u64,
        ends: u64,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        self.end_what_is_open(starts, starts.min(self.previous_ends), context)?;
        let closed = self.sections.reached(delimiter);
        name_the_sections_never_read(&closed, context);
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
        if part.holds == Holds::ASectionWithoutABoundary {
            context.reached_silently(Limit::DamagedStructure);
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
            };
            let scanned = match part.holds {
                Holds::TextOfTheFileItself => {
                    AlreadyScanned::as_the_text_of_the_object(&self.object, &found)
                }
                Holds::AFile
                | Holds::AReport
                | Holds::AMessage
                | Holds::ASectionWithoutABoundary
                | Holds::TheFileAsOneMessage => {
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
                if part.holds == Holds::TheFileAsOneMessage {
                    BlocksSearchedFor::ThoseTheLinesAsWrittenDoNotAnnounce
                } else {
                    BlocksSearchedFor::Any
                },
                context,
            )?;
            if part.irregular.goes_on_after_padding() {
                self.account_for_what_goes_on_after_padding(found, context)?;
            }
        }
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
            context.reached_silently(Limit::DamagedStructure);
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
                self.account_for(
                    ContentLeft { decoded, ..found },
                    None,
                    BlocksSearchedFor::Any,
                    context,
                )?;
            }
        }
        Ok(())
    }

    fn account_for(
        &mut self,
        found: ContentLeft,
        scanned: Option<AlreadyScanned>,
        searched_for: BlocksSearchedFor,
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
            || !announces_an_encoded_block(&self.object, &found, searched_for)?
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
            BlockEnded::Damaged => context.reached_silently(Limit::DamagedStructure),
            BlockEnded::Block { block, damaged } => {
                if damaged {
                    context.reached_silently(Limit::DamagedStructure);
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
        };
        let taken_out = AlreadyScanned::in_a_part_handed_on(&self.handed_on, &found, block.from);
        let left_in_the_object_around_it =
            taken_out.is_none() && matches!(self.at, At::ScannedAsAnObject { .. });
        if left_in_the_object_around_it {
            return Ok(());
        }
        let scanned = taken_out.filter(|_| !block.has_another_reading);
        self.account_for(found, scanned, BlocksSearchedFor::Any, context)?;
        if block.goes_on_after_padding {
            self.account_for_what_goes_on_after_padding(found, context)?;
        }
        Ok(())
    }
}

fn name_the_sections_never_read(closed: &[Closed], context: &mut ModuleContext) {
    if closed.contains(&Closed::WithItsDelimiterNeverSeen) {
        context.reached_silently(Limit::DamagedStructure);
    }
}

impl OneMessage {
    fn goes_on(&mut self, line: &RawLine) {
        if self.base64_ends.is_none() || self.body.encodings.quoted_printable {
            self.body.irregular.note(line);
        }
        if self.base64_ends.is_none() && line.text.contains(&b'=') {
            self.base64_ends = Some(line.ends);
        }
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
        }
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
