use crate::byte_store::Production;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::xml::bytes::XmlBytes;
use crate::xml::characters::{is_space, pass_spaces};
use crate::xml::strict::{NumbersOfReferences, Reference};

const WRITTEN_AT_ONCE: usize = 8 * 1024;
const BYTES_WRITTEN_FOR_A_UNIT: usize = 16;
const UNITS_FOR_A_PART: u64 = 6;
const UNITS_FOR_A_RUN: u64 = 6;
const UNITS_FOR_AN_ESCAPE: u64 = 2;
const UNITS_FOR_A_STOP_IN_A_COPY: u64 = 4;
const UNITS_FOR_A_NUMBER: u64 = 6;
const UNITS_FOR_A_REFERENCE: u64 = 4;
const BITS_OF_A_DIGIT: u32 = 4;
const COMMENT_OPENS: &[u8] = b"<!--";
const COMMENT_ENDS: &[u8] = b"-->";
const CHARACTER_DATA_OPENS: &[u8] = b"<![CDATA[";
const CHARACTER_DATA_ENDS: &[u8] = b"]]>";
const INSTRUCTION_ENDS: &[u8] = b"?>";
const MOST_BYTES_IN_A_CHARACTER: usize = 4;
const DECLARES: &[u8] = b"xmlns";
const NAMESPACES_NOT_DECLARED_ANEW: [&[u8]; 2] = [
    b"http://www.w3.org/XML/1998/namespace",
    b"http://www.w3.org/2000/xmlns/",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastAsciiInValues {
    StandsForItself,
    IsWrittenAsANumber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LikeTheReference {
    ToTheByte,
    Nearly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEnds {
    AsWritten,
    AsOneByte,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attributes {
    ThatDeclare,
    Others,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stretch {
    Text,
    ValueUpTo(u8),
}

enum Piece<'p> {
    Plain(&'p [u8]),
    Mark(u8),
    LineEnd,
    Referred(char),
    NotKnown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Declares {
    Nothing,
    TheDefault,
    APrefix,
    Xml,
    Itself,
}

impl Declares {
    fn in_the_name_at(bytes: &mut XmlBytes<'_>) -> Result<Self, ModuleError> {
        let read = bytes.at_least(DECLARES.len().saturating_add(b":xmlns=".len()))?;
        let ends = |after: &[u8]| after.first().is_none_or(|byte| ends_a_name(*byte));
        Ok(match read.strip_prefix(DECLARES) {
            Some(after) if ends(after) => Self::TheDefault,
            Some(after) => match after.strip_prefix(b":") {
                None => Self::Nothing,
                Some(prefix) if prefix.strip_prefix(b"xml").is_some_and(ends) => Self::Xml,
                Some(prefix) if prefix.strip_prefix(DECLARES).is_some_and(ends) => Self::Itself,
                Some(_) => Self::APrefix,
            },
            None => Self::Nothing,
        })
    }
}

fn copied(out: &mut Out<'_>, run: &[u8]) {
    out.write(run);
}

const fn ends_a_name(byte: u8) -> bool {
    is_space(byte) || matches!(byte, b'=' | b'/' | b'>' | b'?')
}

pub fn write_anew(
    table: &Object<'_>,
    subdocument: ObjectWindow,
    past_ascii: PastAsciiInValues,
    into: &mut dyn Production,
) -> Result<LikeTheReference, ModuleError> {
    let mut writer = Writer {
        bytes: XmlBytes::new(table.clone(), subdocument.offset, subdocument.end()),
        out: Out {
            written: Vec::new(),
            into,
        },
        past_ascii,
        likeness: LikeTheReference::ToTheByte,
    };
    while writer.a_part()? {
        writer.bytes.charge(UNITS_FOR_A_PART)?;
        writer.flush_above(WRITTEN_AT_ONCE)?;
    }
    writer.flush_above(0)?;
    Ok(writer.likeness)
}

#[derive(Default)]
struct Address {
    starts: Vec<u8>,
}

impl Address {
    fn goes_on_with(&mut self, piece: &Piece<'_>) {
        let mut encoded = [0; MOST_BYTES_IN_A_CHARACTER];
        let more: &[u8] = match piece {
            Piece::Plain(plain) => plain,
            Piece::Mark(mark) => std::slice::from_ref(mark),
            Piece::Referred(character) => character.encode_utf8(&mut encoded).as_bytes(),
            Piece::LineEnd | Piece::NotKnown => b" ",
        };
        let longest = NAMESPACES_NOT_DECLARED_ANEW
            .iter()
            .fold(0, |longest, address| longest.max(address.len()));
        let room = longest.saturating_add(1).saturating_sub(self.starts.len());
        self.starts
            .extend_from_slice(more.get(..room).unwrap_or(more));
    }

    fn is_not_declared_anew(&self) -> bool {
        NAMESPACES_NOT_DECLARED_ANEW.contains(&self.starts.as_slice())
    }
}

struct Out<'i> {
    written: Vec<u8>,
    into: &'i mut dyn Production,
}

impl Out<'_> {
    fn write(&mut self, bytes: &[u8]) {
        self.written.extend_from_slice(bytes);
    }

    fn write_a_character(&mut self, character: char) {
        let mut encoded = [0; 4];
        self.write(character.encode_utf8(&mut encoded).as_bytes());
    }

    fn write_a_number(&mut self, character: char) {
        let number = u32::from(character);
        self.write(b"&#x");
        let digits = u32::BITS
            .saturating_sub(number.leading_zeros())
            .div_ceil(BITS_OF_A_DIGIT);
        for place in (0..digits).rev() {
            let digit = number.unbounded_shr(place.saturating_mul(BITS_OF_A_DIGIT)) & 0xf;
            let digit = char::from_digit(digit, 16).unwrap_or_default();
            self.write_a_character(digit.to_ascii_uppercase());
        }
        self.write(b";");
    }

    fn flush_above(&mut self, held: usize, bytes: &XmlBytes<'_>) -> Result<(), ModuleError> {
        if self.written.len() <= held {
            return Ok(());
        }
        let units = self.written.len().div_ceil(BYTES_WRITTEN_FOR_A_UNIT);
        bytes.charge(u64::try_from(units).unwrap_or(u64::MAX))?;
        self.into.write(&self.written)?;
        self.written.clear();
        Ok(())
    }
}

struct Writer<'o, 'i> {
    bytes: XmlBytes<'o>,
    out: Out<'i>,
    past_ascii: PastAsciiInValues,
    likeness: LikeTheReference,
}

impl Writer<'_, '_> {
    fn flush_above(&mut self, held: usize) -> Result<(), ModuleError> {
        self.out.flush_above(held, &self.bytes)
    }

    fn a_part(&mut self) -> Result<bool, ModuleError> {
        match self.bytes.peek()? {
            None => return Ok(false),
            Some(b'<') => {}
            Some(_) => {
                self.text()?;
                return Ok(true);
            }
        }
        if self.bytes.pass_if_next(COMMENT_OPENS)? {
            self.out.write(COMMENT_OPENS);
            self.copy_past(COMMENT_ENDS, LineEnds::AsOneByte)?;
        } else if self.bytes.pass_if_next(CHARACTER_DATA_OPENS)? {
            self.character_data()?;
        } else if self.bytes.pass_if_next(b"<?")? {
            self.out.write(b"<?");
            self.name()?;
            if pass_spaces(&mut self.bytes)? {
                self.out.write(b" ");
            }
            self.copy_past(INSTRUCTION_ENDS, LineEnds::AsOneByte)?;
        } else if self.bytes.pass_if_next(b"</")? {
            self.out.write(b"</");
            self.name()?;
            self.out.write(b">");
            self.pass_the_end_of_a_tag()?;
        } else {
            self.bytes.pass(1);
            self.out.write(b"<");
            self.name()?;
            self.start_tag()?;
        }
        Ok(true)
    }

    fn character_data(&mut self) -> Result<(), ModuleError> {
        self.out.write(CHARACTER_DATA_OPENS);
        loop {
            self.copy_past(CHARACTER_DATA_ENDS, LineEnds::AsWritten)?;
            if !self.bytes.pass_if_next(CHARACTER_DATA_OPENS)? {
                return Ok(());
            }
            self.bytes.charge(UNITS_FOR_A_PART)?;
            let joined = self.bytes.at_least(CHARACTER_DATA_ENDS.len())?;
            if matches!(joined.first(), Some(b']' | b'>'))
                && !joined.starts_with(CHARACTER_DATA_ENDS)
            {
                self.likeness = LikeTheReference::Nearly;
            }
            let sections_joined = self
                .out
                .written
                .len()
                .saturating_sub(CHARACTER_DATA_ENDS.len());
            self.out.written.truncate(sections_joined);
        }
    }

    fn start_tag(&mut self) -> Result<(), ModuleError> {
        let attributes_from = self.bytes.position();
        self.attributes(Attributes::ThatDeclare)?;
        self.bytes.go_to(attributes_from);
        self.attributes(Attributes::Others)?;
        if self.bytes.pass_if_next(b"/>")? {
            self.out.write(b"/>");
            return Ok(());
        }
        self.bytes.pass(1);
        if self.bytes.pass_if_next(b"</")? {
            self.pass_the_end_of_a_tag()?;
            self.out.write(b"/>");
        } else {
            self.out.write(b">");
        }
        Ok(())
    }

    fn attributes(&mut self, wanted: Attributes) -> Result<(), ModuleError> {
        loop {
            pass_spaces(&mut self.bytes)?;
            if matches!(self.bytes.peek()?, None | Some(b'/' | b'>')) {
                return Ok(());
            }
            self.flush_above(WRITTEN_AT_ONCE)?;
            self.bytes.charge(UNITS_FOR_A_PART)?;
            let from = self.bytes.position();
            let declares = Declares::in_the_name_at(&mut self.bytes)?;
            self.each_run_of_a_name(|_, _| {})?;
            pass_spaces(&mut self.bytes)?;
            self.bytes.pass(1);
            pass_spaces(&mut self.bytes)?;
            let Some(quote) = self.bytes.peek()? else {
                return Ok(());
            };
            self.bytes.pass(1);
            let value_from = self.bytes.position();
            let is_empty = self.bytes.peek()? == Some(quote);
            let value = Stretch::ValueUpTo(quote);
            let is_written = match declares {
                Declares::Nothing => wanted == Attributes::Others,
                Declares::TheDefault => wanted == Attributes::ThatDeclare,
                Declares::APrefix => wanted == Attributes::ThatDeclare && !is_empty,
                Declares::Xml => false,
                Declares::Itself => {
                    self.likeness = LikeTheReference::Nearly;
                    false
                }
            };
            if is_written {
                self.bytes.go_to(from);
                self.out.write(b" ");
                self.name()?;
                self.bytes.go_to(value_from);
                self.out.write(b"=");
                match wanted {
                    Attributes::ThatDeclare => self.namespace(value)?,
                    Attributes::Others => {
                        self.out.write(b"\"");
                        self.value(value)?;
                        self.out.write(b"\"");
                    }
                }
            } else {
                each_piece(&mut self.bytes, value, &mut |_, _| Ok(()))?;
            }
            self.bytes.pass(1);
        }
    }

    fn namespace(&mut self, value: Stretch) -> Result<(), ModuleError> {
        let from = self.bytes.position();
        let (mut double, mut single) = (false, false);
        let mut address = Address::default();
        each_piece(&mut self.bytes, value, &mut |piece, _| {
            address.goes_on_with(&piece);
            if let Piece::Mark(mark) = piece {
                double |= mark == b'"';
                single |= mark == b'\'';
            } else if let Piece::Referred(character) = piece {
                double |= character == '"';
                single |= character == '\'';
            }
            Ok(())
        })?;
        if address.is_not_declared_anew() {
            self.likeness = LikeTheReference::Nearly;
        }
        self.bytes.go_to(from);
        let around: &[u8] = if double && !single { b"'" } else { b"\"" };
        let Self {
            bytes,
            out,
            likeness,
            ..
        } = self;
        out.write(around);
        each_piece(bytes, value, &mut |piece, bytes| {
            match piece {
                Piece::Plain(plain) => out.write(plain),
                Piece::Mark(b'"') | Piece::Referred('"') if single => out.write(b"&quot;"),
                Piece::Mark(mark) => out.written.push(mark),
                Piece::LineEnd => out.write(b" "),
                Piece::Referred('&') => out.write(b"&#38;"),
                Piece::Referred(character) => out.write_a_character(character),
                Piece::NotKnown => {
                    out.write(b"&");
                    *likeness = LikeTheReference::Nearly;
                }
            }
            out.flush_above(WRITTEN_AT_ONCE, bytes)
        })?;
        out.write(around);
        Ok(())
    }

    fn value(&mut self, value: Stretch) -> Result<(), ModuleError> {
        let past_ascii = self.past_ascii;
        let Self {
            bytes,
            out,
            likeness,
            ..
        } = self;
        each_piece(bytes, value, &mut |piece, bytes| {
            match piece {
                Piece::Plain(plain) if past_ascii == PastAsciiInValues::IsWrittenAsANumber => {
                    write_past_ascii_as_numbers(plain, out, likeness, bytes)?;
                }
                Piece::Plain(plain) => out.write(plain),
                Piece::Mark(b'"') | Piece::Referred('"') => out.write(b"&quot;"),
                Piece::Mark(b'>') | Piece::Referred('>') => out.write(b"&gt;"),
                Piece::Mark(mark) => out.written.push(mark),
                Piece::LineEnd => out.write(b" "),
                Piece::Referred('<') => out.write(b"&lt;"),
                Piece::Referred('&') => out.write(b"&amp;"),
                Piece::Referred('\t') => out.write(b"&#9;"),
                Piece::Referred('\n') => out.write(b"&#10;"),
                Piece::Referred('\r') => out.write(b"&#13;"),
                Piece::Referred(character)
                    if past_ascii == PastAsciiInValues::IsWrittenAsANumber
                        && !character.is_ascii() =>
                {
                    out.write_a_number(character);
                }
                Piece::Referred(character) => out.write_a_character(character),
                Piece::NotKnown => {
                    out.write(b"&");
                    *likeness = LikeTheReference::Nearly;
                }
            }
            out.flush_above(WRITTEN_AT_ONCE, bytes)
        })
    }

    fn text(&mut self) -> Result<(), ModuleError> {
        let Self {
            bytes,
            out,
            likeness,
            ..
        } = self;
        each_piece(bytes, Stretch::Text, &mut |piece, bytes| {
            match piece {
                Piece::Plain(plain) => out.write(plain),
                Piece::Mark(b'>') | Piece::Referred('>') => out.write(b"&gt;"),
                Piece::Mark(mark) => out.written.push(mark),
                Piece::LineEnd => out.write(b"\n"),
                Piece::Referred('<') => out.write(b"&lt;"),
                Piece::Referred('&') => out.write(b"&amp;"),
                Piece::Referred('\r') => out.write(b"&#13;"),
                Piece::Referred(character) => out.write_a_character(character),
                Piece::NotKnown => {
                    out.write(b"&");
                    *likeness = LikeTheReference::Nearly;
                }
            }
            out.flush_above(WRITTEN_AT_ONCE, bytes)
        })
    }

    fn name(&mut self) -> Result<(), ModuleError> {
        self.each_run_of_a_name(copied)?;
        self.flush_above(WRITTEN_AT_ONCE)
    }

    fn each_run_of_a_name(&mut self, run: fn(&mut Out<'_>, &[u8])) -> Result<(), ModuleError> {
        loop {
            let rest = at_most_a_piece(self.bytes.rest()?);
            let held = rest.len();
            let length = rest
                .iter()
                .position(|byte| ends_a_name(*byte))
                .unwrap_or(held);
            run(&mut self.out, rest.get(..length).unwrap_or_default());
            self.bytes.pass(length);
            if length < held || held == 0 {
                return Ok(());
            }
            self.out.flush_above(WRITTEN_AT_ONCE, &self.bytes)?;
        }
    }

    fn pass_the_end_of_a_tag(&mut self) -> Result<(), ModuleError> {
        loop {
            let rest = self.bytes.rest()?;
            let held = rest.len();
            let end = memchr::memchr(b'>', rest);
            self.bytes
                .pass(end.map_or(held, |end| end.saturating_add(1)));
            if end.is_some() || held == 0 {
                return Ok(());
            }
        }
    }

    fn copy_past(&mut self, ends: &[u8], line_ends: LineEnds) -> Result<(), ModuleError> {
        let first = ends.first().copied().unwrap_or_default();
        loop {
            self.flush_above(WRITTEN_AT_ONCE)?;
            if self.bytes.pass_if_next(ends)? {
                self.out.write(ends);
                return Ok(());
            }
            let rest = at_most_a_piece(self.bytes.rest()?);
            let Some(next) = rest.first().copied() else {
                return Ok(());
            };
            let plain = memchr::memchr2(first, b'\r', rest).unwrap_or(rest.len());
            self.out.write(rest.get(..plain).unwrap_or_default());
            self.bytes.pass(plain);
            if plain > 0 {
                continue;
            }
            self.bytes.charge(UNITS_FOR_A_STOP_IN_A_COPY)?;
            self.bytes.pass(1);
            if next != b'\r' || line_ends == LineEnds::AsWritten {
                self.out.written.push(next);
            } else if self.bytes.peek()? != Some(b'\n') {
                self.out.write(b"\n");
            }
        }
    }
}

fn write_past_ascii_as_numbers(
    plain: &[u8],
    out: &mut Out<'_>,
    likeness: &mut LikeTheReference,
    bytes: &XmlBytes<'_>,
) -> Result<(), ModuleError> {
    for chunk in plain.utf8_chunks() {
        let mut left = chunk.valid();
        while let Some(character) = left.chars().next() {
            let ascii = left.bytes().take_while(u8::is_ascii).count();
            let (written, rest) = left.split_at(ascii.max(character.len_utf8()));
            if ascii > 0 {
                out.write(written.as_bytes());
            } else {
                bytes.charge(UNITS_FOR_A_NUMBER)?;
                out.write_a_number(character);
            }
            left = rest;
        }
        if !chunk.invalid().is_empty() {
            bytes.charge(UNITS_FOR_A_NUMBER)?;
            *likeness = LikeTheReference::Nearly;
            out.write(chunk.invalid());
        }
    }
    Ok(())
}

type EachPiece<'e> = dyn FnMut(Piece<'_>, &XmlBytes<'_>) -> Result<(), ModuleError> + 'e;

fn each_piece(
    bytes: &mut XmlBytes<'_>,
    stretch: Stretch,
    each: &mut EachPiece<'_>,
) -> Result<(), ModuleError> {
    let ends_at = match stretch {
        Stretch::Text => b'<',
        Stretch::ValueUpTo(quote) => quote,
    };
    loop {
        let rest = at_most_a_piece(bytes.at_least(MOST_BYTES_IN_A_CHARACTER)?);
        let Some(next) = rest.first().copied().filter(|next| *next != ends_at) else {
            return Ok(());
        };
        let stops = rest.iter().position(|byte| {
            *byte == ends_at
                || match byte {
                    b'&' | b'>' | b'\r' => true,
                    b'"' | b'\'' | b'\t' | b'\n' => stretch != Stretch::Text,
                    _ => false,
                }
        });
        let plain = match stops {
            Some(plain) => plain,
            None => whole_characters_in(rest),
        };
        if plain > 0 {
            let run = rest.get(..plain).unwrap_or_default().to_vec();
            bytes.charge(UNITS_FOR_A_RUN)?;
            bytes.pass(run.len());
            each(Piece::Plain(&run), bytes)?;
            continue;
        }
        bytes.charge(UNITS_FOR_AN_ESCAPE)?;
        let piece = match next {
            b'&' => {
                bytes.charge(UNITS_FOR_A_REFERENCE)?;
                let numbers = NumbersOfReferences::EndInASemicolon;
                if let Some(reference) = Reference::next_in(bytes, numbers)? {
                    bytes.pass(reference.length);
                    Piece::Referred(reference.stands_for)
                } else {
                    bytes.pass(1);
                    Piece::NotKnown
                }
            }
            b'\r' => {
                bytes.pass(1);
                if bytes.peek()? == Some(b'\n') {
                    bytes.pass(1);
                }
                Piece::LineEnd
            }
            b'\t' | b'\n' => {
                bytes.pass(1);
                Piece::LineEnd
            }
            mark => {
                bytes.pass(1);
                Piece::Mark(mark)
            }
        };
        each(piece, bytes)?;
    }
}

fn at_most_a_piece(held: &[u8]) -> &[u8] {
    held.get(..WRITTEN_AT_ONCE).unwrap_or(held)
}

fn whole_characters_in(run: &[u8]) -> usize {
    match std::str::from_utf8(run) {
        Err(error) if error.error_len().is_none() && error.valid_up_to() > 0 => error.valid_up_to(),
        Ok(_) | Err(_) => run.len(),
    }
}

#[cfg(test)]
mod tests;
