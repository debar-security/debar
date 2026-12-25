use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::xml::characters::Encoding;
use crate::xml::declaration::{
    BYTE_ORDER_MARK, DECLARATION_ENDS, DECLARATION_READ, Declared, DeclaredCharacters,
    READ_FIRST_OF_A_DECLARATION, ReadAsItLies, declaration_in, ends_as_it_should,
    is_the_rest_of_a_declaration, opens_with_a_declaration,
};
use crate::xml::transcoded::one_byte::{OneByte, OneByteReading};
use crate::xml::transcoded::switches::{Switches, SwitchingFamily};
use crate::xml::transcoded::two_bytes::{TwoByteFamily, TwoBytes};
use crate::xml::transcoded::utf_7::{Utf7, Utf7Family};
use crate::xml::transcoded::wide::{Wide, WideReading};

mod joins;
pub mod names;
mod one_byte;
mod switches;
mod two_bytes;
mod utf_7;
mod wide;

const READ_AT_ONCE: u64 = 8 * 1024;
const UNITS_FOR_A_BYTE: u64 = 1;
const UNITS_FOR_A_BYTE_THAT_MAY_JOIN: u64 = 2;
const UNITS_FOR_A_BYTE_AMONG_SWITCHES: u64 = 3;
const UNITS_FOR_AN_ENCODING_LOOKED_UP: u64 = 600;
const OPENS_IN_EBCDIC: &[u8] = b"\x4c\x6f\xa7\x94";
const EBCDIC_BEFORE_ITS_NAME: &[u8] = b"ebcdic-us";
const OPENINGS_OF_WIDE_CHARACTERS: [WideOpening; 10] = [
    WideOpening::unknown_to_the_reference(b"\xff\xfe\0\0", 4, Wide::UTF_32_LEAST_FIRST),
    WideOpening::unknown_to_the_reference(b"\0\0\xfe\xff", 4, Wide::UTF_32_MOST_FIRST),
    WideOpening::unknown_to_the_reference(b"<\0\0\0", 0, Wide::UTF_32_LEAST_FIRST),
    WideOpening::known(b"\xff\xfe", 2, Wide::UTF_16_LEAST_FIRST),
    WideOpening::known(b"\xfe\xff", 2, Wide::UTF_16_MOST_FIRST),
    WideOpening::known(b"<\0?\0", 0, Wide::UTF_16_LEAST_FIRST),
    WideOpening::known(b"\0<\0?", 0, Wide::UTF_16_MOST_FIRST),
    WideOpening::known(b"\0\0\0<", 0, Wide::UTF_32_MOST_FIRST),
    WideOpening::unknown_to_the_reference(b"<\0", 0, Wide::UTF_16_LEAST_FIRST),
    WideOpening::unknown_to_the_reference(b"\0<", 0, Wide::UTF_16_MOST_FIRST),
];

struct WideOpening {
    opens: &'static [u8],
    bytes_of_the_mark: usize,
    wide: Wide,
    known_to_the_reference: bool,
}

impl WideOpening {
    const fn known(opens: &'static [u8], bytes_of_the_mark: usize, wide: Wide) -> Self {
        Self {
            opens,
            bytes_of_the_mark,
            wide,
            known_to_the_reference: true,
        }
    }

    const fn unknown_to_the_reference(
        opens: &'static [u8],
        bytes_of_the_mark: usize,
        wide: Wide,
    ) -> Self {
        Self {
            known_to_the_reference: false,
            ..Self::known(opens, bytes_of_the_mark, wide)
        }
    }

    fn of(starts: &[u8]) -> Option<&'static Self> {
        OPENINGS_OF_WIDE_CHARACTERS
            .iter()
            .find(|opening| starts.starts_with(opening.opens))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharactersToTranscode {
    OneByte(OneByte),
    Utf7(Utf7Family),
    OfTwoBytes(TwoByteFamily),
    AmongSwitches(SwitchingFamily),
    Wide(Wide),
    OnlyPastAscii,
}

impl CharactersToTranscode {
    fn become_known(self) -> bool {
        match self {
            Self::Utf7(_) | Self::Wide(_) => true,
            Self::OneByte(encoding) => encoding.every_character_is_known(),
            Self::OfTwoBytes(_) | Self::AmongSwitches(_) | Self::OnlyPastAscii => false,
        }
    }

    fn hold_ascii(self) -> bool {
        match self {
            Self::OneByte(encoding) => encoding.holds_ascii(),
            Self::Wide(_) => false,
            Self::Utf7(_) | Self::OfTwoBytes(_) | Self::AmongSwitches(_) | Self::OnlyPastAscii => {
                true
            }
        }
    }

    const fn units_for_a_byte(self) -> u64 {
        match self {
            Self::OneByte(encoding) if encoding.joins_letters() => UNITS_FOR_A_BYTE_THAT_MAY_JOIN,
            Self::AmongSwitches(_) => UNITS_FOR_A_BYTE_AMONG_SWITCHES,
            Self::OneByte(_)
            | Self::Utf7(_)
            | Self::OfTwoBytes(_)
            | Self::Wide(_)
            | Self::OnlyPastAscii => UNITS_FOR_A_BYTE,
        }
    }
}

enum Reading {
    OneByte(OneByteReading),
    Utf7(Utf7),
    TwoBytes(TwoBytes),
    Switches(Switches),
    Wide(WideReading),
    OnlyPastAscii,
}

impl Reading {
    fn of(characters: CharactersToTranscode) -> Self {
        match characters {
            CharactersToTranscode::OneByte(encoding) => Self::OneByte(OneByteReading::of(encoding)),
            CharactersToTranscode::Utf7(family) => Self::Utf7(Utf7::of(family)),
            CharactersToTranscode::OfTwoBytes(family) => Self::TwoBytes(TwoBytes::of(family)),
            CharactersToTranscode::AmongSwitches(family) => Self::Switches(Switches::of(family)),
            CharactersToTranscode::Wide(wide) => Self::Wide(WideReading::of(wide)),
            CharactersToTranscode::OnlyPastAscii => Self::OnlyPastAscii,
        }
    }

    fn read(&mut self, piece: &[u8], written: &mut Written) {
        written.bytes.reserve(piece.len());
        match self {
            Self::OneByte(reading) => reading.read_all(piece, written),
            Self::Utf7(reading) => each(piece, |byte| reading.read(byte, written)),
            Self::TwoBytes(reading) => each(piece, |byte| reading.read(byte, written)),
            Self::Switches(reading) => each(piece, |byte| reading.read(byte, written)),
            Self::Wide(reading) => each(piece, |byte| reading.read(byte, written)),
            Self::OnlyPastAscii => each(piece, |byte| {
                if byte.is_ascii() {
                    written.ascii(byte);
                } else {
                    written.a_character_not_known();
                }
            }),
        }
    }

    fn finish(&mut self, written: &mut Written) {
        if let Self::OneByte(reading) = self {
            reading.finish(written);
        }
        if !self.is_between_characters() {
            written.name_what_follows_as_malformed();
        }
    }

    fn is_between_characters(&self) -> bool {
        match self {
            Self::OnlyPastAscii => true,
            Self::OneByte(reading) => reading.is_between_characters(),
            Self::Utf7(reading) => reading.is_between_characters(),
            Self::TwoBytes(reading) => reading.is_between_characters(),
            Self::Switches(reading) => reading.is_between_characters(),
            Self::Wide(reading) => reading.is_between_characters(),
        }
    }
}

fn each(piece: &[u8], mut read: impl FnMut(u8)) {
    for byte in piece {
        read(*byte);
    }
}

pub struct Written {
    bytes: Vec<u8>,
    some_was_malformed: bool,
}

impl Written {
    fn ascii(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    #[inline]
    fn character(&mut self, character: char) {
        if let Ok(byte) = u8::try_from(character)
            && byte.is_ascii()
        {
            self.ascii(byte);
            return;
        }
        let mut encoded = [0u8; 4];
        self.bytes
            .extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
    }

    fn a_character_not_known(&mut self) {
        self.character(char::REPLACEMENT_CHARACTER);
    }

    const fn name_what_follows_as_malformed(&mut self) {
        self.some_was_malformed = true;
    }

    fn malformed(&mut self) {
        self.name_what_follows_as_malformed();
        self.a_character_not_known();
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Transcoded {
    pub encoding: Encoding,
    pub names_an_encoding: bool,
    pub known_to_the_reference: bool,
}

pub enum InUtf8 {
    AsItLies(ReadAsItLies),
    Transcoded(TranscodedDocument),
}

pub struct TranscodedDocument {
    pub document: Rc<dyn ObjectBytes>,
    pub transcoded: Transcoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Follows {
    RestOfTheDeclaration,
    Declaration,
    Document,
}

#[derive(Debug, Clone, Copy)]
struct Conversion {
    characters: CharactersToTranscode,
    names_an_encoding: bool,
    known_to_the_reference: bool,
    starts_at: usize,
    follows: Follows,
}

enum Opening {
    NotUnderstood,
    ReadAsItLies(ReadAsItLies),
    InTwoEncodings(Conversion),
    ToTranscode(Conversion),
}

fn opening(starts: &[u8], work: &WorkMeter) -> Result<Opening, InputError> {
    if let Some(wide) = WideOpening::of(starts) {
        return opening_in_wide_characters(starts, wide, work);
    }
    if starts.starts_with(OPENS_IN_EBCDIC) {
        return OneByte::named(EBCDIC_BEFORE_ITS_NAME)
            .map_or(Ok(Opening::NotUnderstood), |ebcdic| {
                opening_in_ebcdic(starts, ebcdic, work)
            });
    }
    let Declared::Understood(declaration) = declaration_in(starts, work)? else {
        return Ok(Opening::NotUnderstood);
    };
    Ok(match declaration.characters {
        DeclaredCharacters::ToTranscode {
            characters,
            known_to_the_reference,
        } => Opening::ToTranscode(Conversion {
            characters,
            names_an_encoding: true,
            known_to_the_reference: known_to_the_reference && declaration.begins_as_it_should,
            starts_at: declaration.encoding_is_named_until,
            follows: Follows::RestOfTheDeclaration,
        }),
        DeclaredCharacters::ReadInPlace { .. }
        | DeclaredCharacters::Utf16
        | DeclaredCharacters::Unknown => declaration
            .lets_the_document_be_read_as_it_lies()
            .map_or(Opening::NotUnderstood, Opening::ReadAsItLies),
    })
}

fn transcoded_starts(starts: &[u8], characters: CharactersToTranscode) -> Vec<u8> {
    let mut written = Written {
        bytes: Vec::new(),
        some_was_malformed: false,
    };
    let mut reading = Reading::of(characters);
    reading.read(starts, &mut written);
    reading.finish(&mut written);
    written.bytes
}

fn opening_in_wide_characters(
    starts: &[u8],
    opening: &WideOpening,
    work: &WorkMeter,
) -> Result<Opening, InputError> {
    let starts_at = opening.bytes_of_the_mark;
    let characters = CharactersToTranscode::Wide(opening.wide);
    let text = transcoded_starts(starts.get(starts_at..).unwrap_or_default(), characters);
    let declaration = match declaration_in(&text, work)? {
        Declared::Understood(declaration) => Some(declaration),
        Declared::NotUnderstood => None,
    };
    let is_said_alike = opening.known_to_the_reference
        && declaration.is_some_and(|declaration| match declaration.characters {
            DeclaredCharacters::Utf16 => opening.wide.is_in_two_bytes(),
            DeclaredCharacters::ToTranscode {
                characters: CharactersToTranscode::Wide(declared),
                ..
            } => declared.goes_on_from(opening.wide),
            characters => characters == DeclaredCharacters::IN_UTF_8,
        });
    let conversion = Conversion {
        characters,
        names_an_encoding: declaration.is_some_and(|declaration| declaration.names_an_encoding),
        known_to_the_reference: is_said_alike
            && declaration.is_some_and(|declaration| {
                declaration.begins_as_it_should && declaration.ends_as_it_should
            }),
        starts_at,
        follows: if opens_with_a_declaration(&text) {
            Follows::Declaration
        } else {
            Follows::Document
        },
    };
    Ok(if is_said_alike {
        Opening::ToTranscode(conversion)
    } else {
        Opening::InTwoEncodings(conversion)
    })
}

fn opening_in_ebcdic(
    starts: &[u8],
    ebcdic: OneByte,
    work: &WorkMeter,
) -> Result<Opening, InputError> {
    let before = CharactersToTranscode::OneByte(ebcdic);
    let text = transcoded_starts(starts, before);
    let whole = |known_to_the_reference| Conversion {
        characters: before,
        names_an_encoding: true,
        known_to_the_reference,
        starts_at: 0,
        follows: Follows::Declaration,
    };
    let Declared::Understood(declaration) = declaration_in(&text, work)? else {
        return Ok(Opening::InTwoEncodings(whole(false)));
    };
    let named_until = declaration.encoding_is_named_until;
    Ok(match declaration.characters {
        DeclaredCharacters::ToTranscode {
            characters: CharactersToTranscode::OneByte(declared),
            known_to_the_reference,
        } if declared.reads_alike(ebcdic, OPENS_IN_EBCDIC)
            && text.get(..named_until).is_some_and(<[u8]>::is_ascii) =>
        {
            Opening::ToTranscode(Conversion {
                characters: CharactersToTranscode::OneByte(declared),
                names_an_encoding: true,
                known_to_the_reference: known_to_the_reference && declaration.begins_as_it_should,
                starts_at: named_until,
                follows: Follows::RestOfTheDeclaration,
            })
        }
        DeclaredCharacters::IN_UTF_8 => Opening::ToTranscode(whole(
            declaration.begins_as_it_should && declaration.ends_as_it_should,
        )),
        DeclaredCharacters::ReadInPlace { .. }
        | DeclaredCharacters::ToTranscode { .. }
        | DeclaredCharacters::Utf16
        | DeclaredCharacters::Unknown => Opening::InTwoEncodings(whole(false)),
    })
}

pub fn in_utf_8(object: &Object<'_>, context: &mut ModuleContext) -> Result<InUtf8, ModuleError> {
    let (starts, opening) = opening_of(object)?;
    if !matches!(opening, Opening::ReadAsItLies(_)) {
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_ENCODING_LOOKED_UP)?;
    }
    let conversion = match opening {
        Opening::ReadAsItLies(as_it_lies) => return Ok(InUtf8::AsItLies(as_it_lies)),
        Opening::NotUnderstood => {
            return Ok(InUtf8::AsItLies(ReadAsItLies::once_named(context)));
        }
        Opening::InTwoEncodings(conversion) => {
            context.reached_silently(Limit::DamagedStructure);
            conversion
        }
        Opening::ToTranscode(conversion) => conversion,
    };
    let mut production = context.produce()?;
    let ended = transcode(object, conversion, production.as_mut())?;
    match ended.outcome {
        Outcome::IsNoSuchDocument => {
            let after_the_name = starts.get(conversion.starts_at..).unwrap_or_default();
            let as_it_lies = if conversion.characters.hold_ascii() {
                None
            } else {
                ReadAsItLies::past_wide_characters_that_do_not_follow(after_the_name)
            };
            return Ok(InUtf8::AsItLies(
                as_it_lies.unwrap_or_else(|| ReadAsItLies::once_named(context)),
            ));
        }
        Outcome::Malformed => context.reached_silently(Limit::DamagedStructure),
        Outcome::WellFormed => {}
    }
    Ok(InUtf8::Transcoded(TranscodedDocument {
        document: production.finished(),
        transcoded: Transcoded {
            encoding: if conversion.characters.become_known() {
                Encoding::Utf8
            } else {
                Encoding::HoldsAscii
            },
            names_an_encoding: conversion.names_an_encoding,
            known_to_the_reference: conversion.known_to_the_reference
                && ended.the_declaration_ends_as_it_should,
        },
    }))
}

fn opening_of(object: &Object<'_>) -> Result<(Vec<u8>, Opening), InputError> {
    let mut is_read = false;
    let mut read = READ_FIRST_OF_A_DECLARATION;
    loop {
        let starts = starts_of(object, read)?;
        let opening = opening(&starts, &object.work())?;
        let is_settled = match opening {
            Opening::ReadAsItLies(_) | Opening::ToTranscode(_) => true,
            Opening::NotUnderstood | Opening::InTwoEncodings(_) => starts.len() < read,
        };
        if is_settled || is_read {
            return Ok((starts, opening));
        }
        is_read = true;
        read = DECLARATION_READ;
    }
}

fn starts_of(object: &Object<'_>, read: usize) -> Result<Vec<u8>, InputError> {
    let read = object.length().min(u64::try_from(read).unwrap_or(0));
    let mut starts = vec![0u8; usize::try_from(read).unwrap_or(0)];
    object.read_at(0, &mut starts)?;
    let units = if WideOpening::of(&starts).is_some() || starts.starts_with(OPENS_IN_EBCDIC) {
        read
    } else {
        0
    };
    object.work().charge_within_the_budget(units)?;
    Ok(starts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    WellFormed,
    Malformed,
    IsNoSuchDocument,
}

struct Ended {
    outcome: Outcome,
    the_declaration_ends_as_it_should: bool,
}

struct Beginning {
    a_byte_order_mark_may_follow: bool,
    follows: Follows,
    held: Vec<u8>,
}

enum Begun {
    NotYet,
    At {
        from: usize,
        the_declaration_ends_as_it_should: bool,
    },
    Never,
}

impl Beginning {
    fn begun(&self) -> Begun {
        if self.follows == Follows::Document {
            return Begun::At {
                from: 0,
                the_declaration_ends_as_it_should: true,
            };
        }
        let mark = if self.a_byte_order_mark_may_follow && self.held.starts_with(BYTE_ORDER_MARK) {
            BYTE_ORDER_MARK.len()
        } else {
            0
        };
        let held = self.held.get(mark..).unwrap_or_default();
        let read = held.get(..DECLARATION_READ).unwrap_or(held);
        let Some(end) = memchr::memmem::find(read, DECLARATION_ENDS) else {
            return if read.len() < DECLARATION_READ {
                Begun::NotYet
            } else {
                Begun::Never
            };
        };
        let declaration = read.get(..end).unwrap_or_default();
        if self.follows == Follows::RestOfTheDeclaration
            && !is_the_rest_of_a_declaration(declaration)
        {
            return Begun::Never;
        }
        Begun::At {
            from: mark
                .saturating_add(end)
                .saturating_add(DECLARATION_ENDS.len()),
            the_declaration_ends_as_it_should: self.follows != Follows::RestOfTheDeclaration
                || ends_as_it_should(declaration),
        }
    }
}

fn transcode(
    object: &Object<'_>,
    conversion: Conversion,
    into: &mut dyn Production,
) -> Result<Ended, ModuleError> {
    let mut reading = Reading::of(conversion.characters);
    let mut written = Written {
        bytes: Vec::new(),
        some_was_malformed: false,
    };
    let mut beginning = Some(Beginning {
        a_byte_order_mark_may_follow: matches!(
            conversion.characters,
            CharactersToTranscode::Wide(Wide::UTF_16_LEAST_FIRST | Wide::UTF_16_MOST_FIRST)
        ),
        follows: conversion.follows,
        held: Vec::new(),
    });
    let mut at = u64::try_from(conversion.starts_at).unwrap_or(u64::MAX);
    let mut piece = Vec::new();
    let mut ends_well = false;
    let mut is_read = false;
    while !is_read {
        let length = object.length().saturating_sub(at).min(READ_AT_ONCE);
        object.work().charge_within_the_budget(
            length.saturating_mul(conversion.characters.units_for_a_byte()),
        )?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        written.bytes.clear();
        reading.read(&piece, &mut written);
        at = at.saturating_add(length);
        is_read = at >= object.length();
        if is_read {
            reading.finish(&mut written);
        }
        if let Some(mut held) = beginning.take() {
            held.held.extend_from_slice(&written.bytes);
            match held.begun() {
                Begun::NotYet => beginning = Some(held),
                Begun::At {
                    from,
                    the_declaration_ends_as_it_should,
                } => {
                    ends_well = the_declaration_ends_as_it_should;
                    into.write(held.held.get(from..).unwrap_or_default())?;
                }
                Begun::Never => {
                    return Ok(Ended {
                        outcome: Outcome::IsNoSuchDocument,
                        the_declaration_ends_as_it_should: false,
                    });
                }
            }
        } else {
            into.write(&written.bytes)?;
        }
    }
    let outcome = if beginning.is_some() {
        Outcome::IsNoSuchDocument
    } else if written.some_was_malformed {
        Outcome::Malformed
    } else {
        Outcome::WellFormed
    };
    Ok(Ended {
        outcome,
        the_declaration_ends_as_it_should: ends_well,
    })
}

#[cfg(test)]
mod tests;
