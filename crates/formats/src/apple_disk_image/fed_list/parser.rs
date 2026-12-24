use crate::apple_disk_image::encoding_names::LONGEST_ENCODING_NAME;
use crate::apple_disk_image::fed_list::Stopped;
use crate::apple_disk_image::fed_list::conversion::{Conversion, Converted};
use crate::apple_disk_image::fed_list::entities::Entities;
use crate::apple_disk_image::fed_list::input::Input;
use crate::apple_disk_image::fed_list::markup::{Met, OpenElements, reference};
use crate::apple_disk_image::fed_list::nodes::{Node, Nodes};
use crate::apple_disk_image::fed_list::subset::{EndOfTheSubset, document_type, internal_subset};
use crate::apple_disk_image::list_characters::{CodePage, Encoding};
use crate::held_bytes::GrowingRoom;

pub const BYTES_SHOWING_THE_ENCODING: usize = 4;
const TEXT_READ_WITHOUT_ITS_END: usize = 300;
const MARK_THAT_MAY_END_A_SECTION: usize = 2;
const MOST_BYTES_WAITING: usize = 10_000_000;
const BYTES_KEPT_BEHIND: u64 = 4096;
const BYTES_LEFT_BEHIND: u64 = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    BeforeTheDocumentType,
    InTheDocumentType,
    BeforeTheRoot,
    StartTag,
    Content,
    Section,
    EndTag,
    BehindTheRoot,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitsFor {
    Nothing,
    AnEndMark,
}

#[derive(Debug, Clone, Copy, Default)]
struct LastMarks {
    opens: Option<u64>,
    closes_before: Option<u64>,
    closes_behind: Option<u64>,
    closes_last: Option<u64>,
    quote: Option<u8>,
}

impl LastMarks {
    fn go_on_with(&mut self, added: &[u8], from: u64) {
        let at = |passed: usize| from.saturating_add(u64::try_from(passed).unwrap_or(u64::MAX));
        let mut behind = added;
        let mut behind_from = 0;
        if let Some(opens) = added.iter().rposition(|byte| *byte == b'<') {
            let before = added.get(..opens).unwrap_or_default();
            let closes = before.iter().rposition(|byte| *byte == b'>').map(at);
            self.closes_before = closes.or(self.closes_last);
            self.opens = Some(at(opens));
            self.closes_behind = None;
            self.quote = None;
            behind_from = opens.saturating_add(1);
            behind = added.get(behind_from..).unwrap_or_default();
        }
        if self.closes_behind.is_none() {
            for (passed, byte) in behind.iter().enumerate() {
                match (self.quote, byte) {
                    (Some(quote), byte) if *byte == quote => self.quote = None,
                    (None, b'>') => {
                        self.closes_behind = Some(at(behind_from.saturating_add(passed)));
                        break;
                    }
                    (None, b'"' | b'\'') => self.quote = Some(*byte),
                    _ => {}
                }
            }
        }
        let closes = added.iter().rposition(|byte| *byte == b'>').map(at);
        self.closes_last = closes.or(self.closes_last);
    }

    fn closes(&self) -> Option<u64> {
        self.opens?;
        self.closes_behind.or(self.closes_before)
    }
}

pub struct Parser {
    input: Input,
    room: GrowingRoom,
    forgotten: u64,
    kept_from: u64,
    is_past_its_encoding: bool,
    conversion: Option<Conversion>,
    state: State,
    waits_for: WaitsFor,
    marks_are_kept: bool,
    marks: LastMarks,
    looked_to: u64,
    end_of_the_subset: EndOfTheSubset,
    pub entities: Entities,
    elements: OpenElements,
    pub nodes: Nodes,
}

impl Parser {
    pub fn started_with(first: &[u8], entities: Entities) -> (Self, Option<Stopped>) {
        let mut parser = Self {
            input: Input::of(std::rc::Rc::new(Vec::new())),
            room: entities.memory().growing_room(),
            forgotten: 0,
            kept_from: 0,
            is_past_its_encoding: false,
            conversion: None,
            state: State::Start,
            waits_for: WaitsFor::Nothing,
            marks_are_kept: false,
            marks: LastMarks::default(),
            looked_to: 0,
            end_of_the_subset: EndOfTheSubset::default(),
            elements: OpenElements::of_the_list(&entities),
            entities,
            nodes: Nodes::default(),
        };
        let failed = parser.shows_its_encoding(first).err();
        (parser, failed)
    }

    fn shows_its_encoding(&mut self, first: &[u8]) -> Result<(), Stopped> {
        self.append(first)?;
        if first.len() >= BYTES_SHOWING_THE_ENCODING {
            self.see_the_encoding()?;
        }
        Ok(())
    }

    pub fn has_ended(&self) -> bool {
        self.state == State::Ended
    }

    fn at(&self) -> u64 {
        self.forgotten
            .saturating_add(u64::try_from(self.input.at()).unwrap_or(u64::MAX))
    }

    fn append(&mut self, more: &[u8]) -> Result<(), Stopped> {
        self.entities.bytes_are_read(more.len())?;
        let from = self
            .forgotten
            .saturating_add(u64::try_from(self.input.length()).unwrap_or(u64::MAX));
        self.input.append(more, &mut self.room)?;
        self.marks.go_on_with(more, from);
        Ok(())
    }

    fn see_the_encoding(&mut self) -> Result<(), Stopped> {
        self.is_past_its_encoding = true;
        let encoding = match self.input.rest() {
            [0, 0, 0, b'<', ..] => Encoding::FourBytesBigEndian,
            [b'<', 0, 0, 0, ..] | [0, 0, b'<', 0, ..] | [0, b'<', 0, 0, ..] => {
                return Err(Stopped::IllFormed);
            }
            [0x4c, 0x6f, 0xa7, 0x94, ..] => Encoding::Ebcdic(CodePage::UnitedStates),
            [b'<', 0, b'?', 0, ..] => Encoding::Utf16LittleEndian,
            [0, b'<', 0, b'?', ..] => Encoding::Utf16BigEndian,
            [0xfe, 0xff, ..] => {
                self.input.pass(2);
                Encoding::Utf16BigEndian
            }
            [0xff, 0xfe, ..] => {
                self.input.pass(2);
                Encoding::Utf16LittleEndian
            }
            [0xef, 0xbb, 0xbf, ..] => {
                self.input.pass(3);
                return Ok(());
            }
            _ => return Ok(()),
        };
        self.convert_from_here(encoding)
    }

    fn convert_from_here(&mut self, encoding: Encoding) -> Result<(), Stopped> {
        let unconverted = self.input.rest().to_vec();
        let passed = self.input.at();
        self.input = Input::of(std::rc::Rc::new(Vec::new()));
        self.forgotten = 0;
        self.kept_from = 0;
        self.looked_to = 0;
        self.marks = LastMarks::default();
        let mut conversion = Conversion::from(encoding, unconverted, passed);
        let mut converted = Vec::new();
        let outcome = conversion.start_into(&mut converted);
        self.conversion = Some(conversion);
        self.append(&converted)?;
        if outcome == Converted::NothingButAFault {
            return Err(Stopped::IllFormed);
        }
        Ok(())
    }

    pub fn is_fed(&mut self, piece: &[u8]) -> Result<(), Stopped> {
        let (piece, held_back) = match piece.split_last() {
            Some((b'\r', before)) => (before, &b"\r"[..]),
            _ => (piece, &[][..]),
        };
        let mut rest = piece;
        while !rest.is_empty() {
            let taken = match &self.conversion {
                Some(conversion) if self.state == State::Start => {
                    conversion.takes_at_first().min(rest.len())
                }
                _ => rest.len(),
            };
            let (now, later) = rest.split_at_checked(taken).unwrap_or((rest, &[]));
            rest = later;
            let before = self.input.length();
            self.take(now)?;
            let added = self
                .input
                .bytes_in(before..self.input.length())
                .contains(&b'>');
            let is_the_first = before == 0 && self.forgotten == 0;
            if !rest.is_empty() || is_the_first || added || !self.waits_for_an_end_mark() {
                self.parse(false)?;
            }
            self.does_not_hold_too_much()?;
        }
        if piece.is_empty() {
            self.take(&[])?;
            self.parse(false)?;
            self.does_not_hold_too_much()?;
        }
        if !held_back.is_empty() {
            self.take(held_back)?;
        }
        Ok(())
    }

    pub fn ends(&mut self) -> Result<(), Stopped> {
        self.take(&[])?;
        self.parse(true)?;
        self.does_not_hold_too_much()?;
        if self.state != State::BehindTheRoot || self.input.left() > 0 {
            return Err(Stopped::IllFormed);
        }
        self.state = State::Ended;
        Ok(())
    }

    fn does_not_hold_too_much(&self) -> Result<(), Stopped> {
        if self.input.left() > MOST_BYTES_WAITING {
            Err(Stopped::IllFormed)
        } else {
            Ok(())
        }
    }

    fn take(&mut self, piece: &[u8]) -> Result<(), Stopped> {
        let Some(conversion) = &mut self.conversion else {
            return self.append(piece);
        };
        let mut converted = Vec::new();
        let outcome = conversion.more_into(piece, &mut converted);
        self.append(&converted)?;
        if outcome == Converted::NothingButAFault {
            return Err(Stopped::IllFormed);
        }
        Ok(())
    }

    fn waits_for_an_end_mark(&self) -> bool {
        self.waits_for == WaitsFor::AnEndMark
            || matches!(
                self.state,
                State::StartTag | State::EndTag | State::Section | State::InTheDocumentType
            )
    }

    fn finds(&mut self, mark: &[u8], passed: usize) -> Result<bool, Stopped> {
        let looked = usize::try_from(self.looked_to.saturating_sub(self.at())).unwrap_or(0);
        let from = passed.max(looked);
        let left = self.input.rest().get(from..).unwrap_or_default();
        let found = left.windows(mark.len()).position(|bytes| bytes == mark);
        let looked_at = found.map_or(left.len(), |at| at.saturating_add(mark.len()));
        let is_found = found.is_some();
        self.entities.bytes_are_looked_at(looked_at)?;
        self.looked_to = if is_found {
            0
        } else {
            let not_looked_at = left.len().min(mark.len().saturating_sub(1));
            let looked = self.input.left().saturating_sub(not_looked_at).max(from);
            self.at()
                .saturating_add(u64::try_from(looked).unwrap_or(u64::MAX))
        };
        Ok(is_found)
    }

    fn found_behind(&self, mark: &[u8]) -> usize {
        self.input
            .rest()
            .windows(mark.len())
            .position(|bytes| bytes == mark)
            .unwrap_or(0)
    }

    fn waits_for_the_end_of(
        &mut self,
        mark: &[u8],
        passed: usize,
        is_last: bool,
    ) -> Result<bool, Stopped> {
        let waits = !self.finds(mark, passed)? && !is_last;
        if waits {
            self.waits_for = WaitsFor::AnEndMark;
        } else {
            self.waits_for = WaitsFor::Nothing;
            self.marks_are_kept = true;
        }
        Ok(waits)
    }

    fn marks_seen(&self) -> LastMarks {
        if self.marks_are_kept {
            self.marks
        } else {
            LastMarks::default()
        }
    }

    fn parse(&mut self, is_last: bool) -> Result<(), Stopped> {
        let passed = u64::try_from(self.input.at()).unwrap_or(u64::MAX);
        if passed > BYTES_KEPT_BEHIND && self.input.at() >= self.input.left() {
            let forgotten = self.input.forget_what_was_passed();
            self.forgotten = self
                .forgotten
                .saturating_add(u64::try_from(forgotten).unwrap_or(u64::MAX));
        }
        if self.at().saturating_sub(self.kept_from) > BYTES_KEPT_BEHIND {
            self.kept_from = self.at().saturating_sub(BYTES_LEFT_BEHIND);
            self.end_of_the_subset.starts_again();
        }
        let mut seen = self.marks_seen();
        while self.input.left() > 0 {
            if self.state != State::Start
                && self
                    .conversion
                    .as_ref()
                    .is_some_and(Conversion::has_unconverted)
            {
                let mut converted = Vec::new();
                if let Some(conversion) = &mut self.conversion {
                    conversion.more_into(&[], &mut converted);
                }
                self.append(&converted)?;
            }
            let goes_on = match self.state {
                State::Start => self.start(is_last)?,
                State::BeforeTheDocumentType | State::BeforeTheRoot => {
                    self.before_the_root(&mut seen, is_last)?
                }
                State::InTheDocumentType => self.in_the_document_type()?,
                State::StartTag => self.start_tag(&seen, is_last)?,
                State::EndTag => self.end_tag(&seen, is_last)?,
                State::Content => self.content(&seen, is_last)?,
                State::Section => self.section()?,
                State::BehindTheRoot => self.behind_the_root(is_last)?,
                State::Ended => false,
            };
            if !goes_on {
                break;
            }
        }
        Ok(())
    }

    fn start(&mut self, is_last: bool) -> Result<bool, Stopped> {
        if !self.is_past_its_encoding {
            if self.input.left() < BYTES_SHOWING_THE_ENCODING {
                return Ok(false);
            }
            self.see_the_encoding()?;
            return Ok(true);
        }
        if self.input.left() < 2 {
            return Ok(false);
        }
        if self.input.byte() == 0 {
            return Err(Stopped::IllFormed);
        }
        if self.input.starts_with(b"<?") {
            if self.input.left() < 5 || !(self.finds(b"?>", 0)? || is_last) {
                return Ok(false);
            }
            if self.input.starts_with(b"<?xml")
                && matches!(self.input.byte_behind(5), b' ' | b'\t' | b'\r' | b'\n')
            {
                self.declaration()?;
            }
        }
        self.state = State::BeforeTheDocumentType;
        Ok(true)
    }

    fn declaration(&mut self) -> Result<(), Stopped> {
        self.input.passed_or_ill_formed(b"<?xml")?;
        self.input.skip_spaces();
        self.input.passed_or_ill_formed(b"version")?;
        self.version()?;
        let mut spaced = self.input.skip_spaces();
        if self.input.passed(b"?>") {
            return Ok(());
        }
        if !spaced {
            return Err(Stopped::IllFormed);
        }
        if self.input.passed(b"encoding") {
            let must_be_followed_by_a_space = self.encoding()?;
            spaced = self.input.skip_spaces();
            if !spaced && must_be_followed_by_a_space {
                return self.input.passed_or_ill_formed(b"?>");
            }
        }
        if self.input.passed(b"standalone") {
            let quote = self.quote_behind_an_equals_sign()?;
            self.entities.stands_alone = self.input.passed(b"yes");
            if !self.entities.stands_alone {
                self.input.passed_or_ill_formed(b"no")?;
            }
            self.input.passed_or_ill_formed(&[quote])?;
            self.input.skip_spaces();
        }
        self.input.passed_or_ill_formed(b"?>")
    }

    fn quote_behind_an_equals_sign(&mut self) -> Result<u8, Stopped> {
        self.input.skip_spaces();
        self.input.passed_or_ill_formed(b"=")?;
        self.input.skip_spaces();
        self.input.a_quote()
    }

    fn version(&mut self) -> Result<(), Stopped> {
        let quote = self.quote_behind_an_equals_sign()?;
        self.input.passed_or_ill_formed(b"1.")?;
        while self.input.byte().is_ascii_digit() {
            self.input.pass(1);
        }
        self.input.passed_or_ill_formed(&[quote])
    }

    fn encoding(&mut self) -> Result<bool, Stopped> {
        let quote = self.quote_behind_an_equals_sign()?;
        let length = self
            .input
            .rest()
            .iter()
            .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            .count();
        let mut name = self
            .input
            .rest()
            .get(..length)
            .filter(|name| name.len() <= LONGEST_ENCODING_NAME)
            .unwrap_or_default()
            .to_vec();
        name.make_ascii_uppercase();
        self.input.pass(length);
        self.input.passed_or_ill_formed(&[quote])?;
        if !name.first().is_some_and(u8::is_ascii_alphabetic) {
            return Err(Stopped::IllFormed);
        }
        match name.as_slice() {
            b"UTF-16" | b"UTF16" if self.conversion.is_none() => Err(Stopped::IllFormed),
            b"UTF-8" | b"UTF8" | b"UTF-16" | b"UTF16" => Ok(false),
            name => {
                let encoding = Encoding::called(name).ok_or(Stopped::IllFormed)?;
                match &mut self.conversion {
                    Some(conversion) => conversion.goes_on_in(encoding),
                    None => self.convert_from_here(encoding)?,
                }
                Ok(true)
            }
        }
    }

    fn before_the_root(&mut self, seen: &mut LastMarks, is_last: bool) -> Result<bool, Stopped> {
        self.input.skip_spaces();
        let left = self.input.left();
        if left < 2 {
            return Ok(false);
        }
        let may_name_its_type = self.state == State::BeforeTheDocumentType;
        if self.input.starts_with(b"<?") || self.input.starts_with(b"<!--") {
            return self.instruction_or_comment(0, is_last);
        }
        if may_name_its_type && self.input.starts_with(b"<!DOCTYPE") {
            if self.waits_for_the_end_of(b">", 0, is_last)? {
                return Ok(false);
            }
            self.marks_are_kept = false;
            self.input = document_type(self.input.clone(), &mut self.entities, self.forgotten)?;
            self.nodes.add(Node::AnyOther);
            self.state = if self.input.byte() == b'[' && self.input.left() > 0 {
                State::InTheDocumentType
            } else {
                State::BeforeTheRoot
            };
            return Ok(true);
        }
        let shown_whole = if may_name_its_type { 9 } else { 4 };
        if self.input.starts_with(b"<!") && left < shown_whole {
            return Ok(false);
        }
        self.state = State::StartTag;
        self.marks_are_kept = true;
        *seen = self.marks_seen();
        Ok(true)
    }

    fn instruction_or_comment(
        &mut self,
        looked_for_behind: usize,
        is_last: bool,
    ) -> Result<bool, Stopped> {
        let is_an_instruction = self.input.starts_with(b"<?");
        let waits = if is_an_instruction {
            self.waits_for_the_end_of(b"?>", 0, is_last)?
        } else {
            self.waits_for_the_end_of(b"-->", looked_for_behind, is_last)?
        };
        if waits {
            return Ok(false);
        }
        if is_an_instruction {
            self.input.instruction()?;
        } else {
            self.input.comment()?;
        }
        self.nodes.add(Node::AnyOther);
        Ok(true)
    }

    fn in_the_document_type(&mut self) -> Result<bool, Stopped> {
        if !self.end_of_the_subset.is_in(self.input.rest()) {
            return Ok(false);
        }
        self.input = internal_subset(self.input.clone(), &mut self.entities, self.forgotten)?;
        self.state = State::BeforeTheRoot;
        Ok(true)
    }

    fn start_tag(&mut self, seen: &LastMarks, is_last: bool) -> Result<bool, Stopped> {
        if self.input.left() < 2 {
            return Ok(false);
        }
        if self.input.byte() != b'<' {
            return Err(Stopped::IllFormed);
        }
        if !is_last && seen.closes().is_none_or(|closes| self.at() >= closes) {
            return Ok(false);
        }
        let tag =
            self.elements
                .start_tag(&mut self.input, &mut self.entities, 0, self.forgotten)?;
        if self.nodes.open() > 0 {
            for _ in 0..tag.unknown_entities_in_attributes {
                self.nodes.add(Node::AnyOther);
            }
        }
        self.entities.an_element_started = true;
        self.nodes.add(Node::Start {
            is_empty: tag.is_empty,
        });
        self.state = self.state_among_elements();
        Ok(true)
    }

    fn state_among_elements(&self) -> State {
        if self.elements.count() == 0 {
            State::BehindTheRoot
        } else {
            State::Content
        }
    }

    fn end_tag(&mut self, seen: &LastMarks, is_last: bool) -> Result<bool, Stopped> {
        if self.input.left() < 2
            || (!is_last && seen.closes().is_none_or(|closes| self.at() >= closes))
        {
            return Ok(false);
        }
        self.elements.end_tag(&mut self.input)?;
        self.nodes.add(Node::End);
        self.state = self.state_among_elements();
        Ok(true)
    }

    fn content(&mut self, seen: &LastMarks, is_last: bool) -> Result<bool, Stopped> {
        let left = self.input.left();
        if left < 2 {
            return Ok(false);
        }
        if self.input.starts_with(b"<?") || self.input.starts_with(b"<!--") {
            return self.instruction_or_comment(4, is_last);
        }
        if self.input.starts_with(b"</") {
            self.state = State::EndTag;
        } else if self.input.passed(b"<![CDATA[") {
            self.state = State::Section;
            self.looked_to = 0;
        } else if self.input.starts_with(b"<!") {
            if left < 9 {
                return Ok(false);
            }
            return Err(Stopped::IllFormed);
        } else if self.input.byte() == b'<' {
            self.state = State::StartTag;
        } else if self.input.byte() == b'&' {
            if !self.finds(b";", 0)? && !is_last {
                return Ok(false);
            }
            let met = reference(&mut self.input, &mut self.entities, 0, self.forgotten)?;
            self.nodes.add(match met {
                Met::AText => Node::Text,
                Met::AnEntity => Node::AnyOther,
            });
        } else {
            let is_shown =
                left >= TEXT_READ_WITHOUT_ITS_END || seen.opens.is_some_and(|at| self.at() <= at);
            if !is_shown && !is_last {
                return Ok(false);
            }
            self.looked_to = 0;
            self.input.text()?;
            self.nodes.add(Node::Text);
        }
        Ok(true)
    }

    fn section(&mut self) -> Result<bool, Stopped> {
        if self.finds(b"]]>", 0)? {
            let length = self.found_behind(b"]]>");
            self.input.section_to(length, true)?;
            self.input.pass(3);
            self.nodes.add(Node::Section);
            self.state = State::Content;
            return Ok(true);
        }
        let shown = TEXT_READ_WITHOUT_ITS_END.saturating_add(MARK_THAT_MAY_END_A_SECTION);
        if self.input.left() >= shown {
            self.input.section_to(TEXT_READ_WITHOUT_ITS_END, false)?;
            self.nodes.add(Node::Section);
        }
        Ok(false)
    }

    fn behind_the_root(&mut self, is_last: bool) -> Result<bool, Stopped> {
        self.input.skip_spaces();
        let left = self.input.left();
        if left < 2 {
            return Ok(false);
        }
        if self.input.starts_with(b"<?") || self.input.starts_with(b"<!--") {
            return self.instruction_or_comment(0, is_last);
        }
        if self.input.starts_with(b"<!") && left < 4 {
            return Ok(false);
        }
        Err(Stopped::IllFormed)
    }
}
