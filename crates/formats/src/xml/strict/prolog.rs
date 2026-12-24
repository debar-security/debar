use debar_platform::input::InputError;

use crate::xml::characters::{Broken, Encoding};
use crate::xml::names::pass_a_name;
use crate::xml::strict::{Entities, Event, Place, StrictReader, UNITS_FOR_A_STOP};
use crate::xml::transcoded::CharactersToTranscode;
use crate::xml::transcoded::switches::SwitchingFamily;
use crate::xml::transcoded::two_bytes::TwoByteFamily;

const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";
const DECLARATION_OPENS: &[u8] = b"<?xml";
pub const DECLARATION_READ: usize = 1_024;
const DOCUMENT_TYPE_OPENS: &[u8] = b"<!DOCTYPE";
const HOLD_ASCII_AND_ARE_KNOWN_TO_THE_REFERENCE: [&[u8]; 150] = [
    b"ansi_x3.4-1968",
    b"iso646-us",
    b"iso-ir-6",
    b"cp367",
    b"ibm367",
    b"iso-8859-2",
    b"iso_8859-2",
    b"iso8859-2",
    b"latin2",
    b"l2",
    b"csisolatin2",
    b"iso-8859-3",
    b"iso_8859-3",
    b"iso8859-3",
    b"latin3",
    b"l3",
    b"iso-8859-4",
    b"iso_8859-4",
    b"iso8859-4",
    b"latin4",
    b"l4",
    b"iso-8859-5",
    b"iso_8859-5",
    b"iso8859-5",
    b"cyrillic",
    b"iso-8859-6",
    b"iso_8859-6",
    b"iso8859-6",
    b"arabic",
    b"iso-8859-7",
    b"iso_8859-7",
    b"iso8859-7",
    b"greek",
    b"greek8",
    b"iso-8859-8",
    b"iso_8859-8",
    b"iso8859-8",
    b"hebrew",
    b"iso-8859-9",
    b"iso_8859-9",
    b"iso8859-9",
    b"latin5",
    b"l5",
    b"iso-8859-10",
    b"iso_8859-10",
    b"iso8859-10",
    b"latin6",
    b"l6",
    b"iso-8859-11",
    b"iso8859-11",
    b"iso-8859-13",
    b"iso8859-13",
    b"latin7",
    b"l7",
    b"iso-8859-14",
    b"iso_8859-14",
    b"iso8859-14",
    b"latin8",
    b"l8",
    b"iso-8859-15",
    b"iso_8859-15",
    b"iso8859-15",
    b"latin-9",
    b"latin9",
    b"iso-8859-16",
    b"iso_8859-16",
    b"iso8859-16",
    b"latin10",
    b"l10",
    b"windows-1250",
    b"cp1250",
    b"ms-ee",
    b"windows-1251",
    b"cp1251",
    b"ms-cyrl",
    b"windows-1252",
    b"cp1252",
    b"ms-ansi",
    b"windows-1253",
    b"cp1253",
    b"ms-greek",
    b"windows-1254",
    b"cp1254",
    b"ms-turk",
    b"windows-1255",
    b"cp1255",
    b"ms-hebr",
    b"windows-1256",
    b"cp1256",
    b"ms-arab",
    b"windows-1257",
    b"cp1257",
    b"winbaltrim",
    b"windows-1258",
    b"cp1258",
    b"windows-874",
    b"cp874",
    b"tis-620",
    b"tis620",
    b"iso-ir-166",
    b"koi8-r",
    b"koi8-u",
    b"koi8-ru",
    b"koi8-t",
    b"cp850",
    b"ibm850",
    b"cp862",
    b"ibm862",
    b"cp866",
    b"ibm866",
    b"cp437",
    b"ibm437",
    b"cp852",
    b"ibm852",
    b"cp855",
    b"ibm855",
    b"cp857",
    b"ibm857",
    b"cp858",
    b"cp775",
    b"ibm775",
    b"cp737",
    b"cp1133",
    b"cp1125",
    b"macintosh",
    b"mac",
    b"maccyrillic",
    b"hp-roman8",
    b"roman8",
    b"r8",
    b"armscii-8",
    b"georgian-academy",
    b"georgian-ps",
    b"pt154",
    b"rk1048",
    b"tcvn",
    b"tcvn5712-1",
    b"viscii",
    b"tscii",
    b"euc-jp",
    b"eucjp",
    b"euc-cn",
    b"euccn",
    b"gb2312",
    b"csgb2312",
    b"euc-tw",
    b"euctw",
    b"euc-kr",
    b"euckr",
    b"cseuckr",
];
const HOLD_ASCII_AND_ARE_NOT_KNOWN_TO_THE_REFERENCE: [&[u8]; 51] = [
    b"utf-16",
    b"utf-16le",
    b"utf-16be",
    b"unicode",
    b"ucs-2",
    b"iso-10646-ucs-2",
    b"cesu-8",
    b"x-mac-roman",
    b"x-mac-cyrillic",
    b"x-mac-ce",
    b"x-macroman",
    b"mac-roman",
    b"x-euc-jp",
    b"x-euc-kr",
    b"x-user-defined",
    b"8859-1",
    b"x-cp1250",
    b"x-cp1251",
    b"x-cp1252",
    b"win-1250",
    b"win-1251",
    b"win-1252",
    b"ibm-850",
    b"850",
    b"437",
    b"866",
    b"dos-720",
    b"dos-862",
    b"ibm-437",
    b"ibm-866",
    b"iso-8859-12",
    b"iso-8859-8-i",
    b"x-ascii",
    b"ansi",
    b"mulelao-1",
    b"logical",
    b"iso_8859-11",
    b"iso_8859-13",
    b"cp1131",
    b"macroman",
    b"maccentraleurope",
    b"maciceland",
    b"maccroatian",
    b"macromania",
    b"macukraine",
    b"macgreek",
    b"macturkish",
    b"machebrew",
    b"macarabic",
    b"macthai",
    b"viscii1.1-1",
];
const TRANSCODED: [NamesOfCharacters; 20] = [
    NamesOfCharacters {
        names: &[
            b"iso-8859-1",
            b"iso_8859-1",
            b"iso8859-1",
            b"iso-ir-100",
            b"latin1",
            b"l1",
            b"cp819",
            b"ibm819",
            b"csisolatin1",
        ],
        characters: CharactersToTranscode::Latin1,
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"utf-7", b"utf7"],
        characters: CharactersToTranscode::Utf7,
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[
            b"shift_jis",
            b"shift-jis",
            b"sjis",
            b"ms_kanji",
            b"csshiftjis",
        ],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::ShiftJis),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"cp932", b"ms932", b"windows-31j"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::ShiftJisOfWindows),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"shiftjis", b"x-sjis", b"x-shift-jis"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::ShiftJisOfWindows),
        known_to_the_reference: false,
    },
    NamesOfCharacters {
        names: &[b"gbk", b"cp936", b"ms936", b"windows-936"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Gbk),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"x-gbk"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Gbk),
        known_to_the_reference: false,
    },
    NamesOfCharacters {
        names: &[b"gb18030"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Gb18030),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[
            b"big5",
            b"big-5",
            b"big-five",
            b"bigfive",
            b"cn-big5",
            b"cp950",
            b"big5-hkscs",
            b"big5hkscs",
        ],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Big5),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"csbig5", b"x-big5"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Big5),
        known_to_the_reference: false,
    },
    NamesOfCharacters {
        names: &[b"cp949", b"uhc"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Uhc),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[
            b"windows-949",
            b"x-windows-949",
            b"ks_c_5601-1987",
            b"ksc5601",
            b"ksc_5601",
            b"ks_c_5601",
        ],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Uhc),
        known_to_the_reference: false,
    },
    NamesOfCharacters {
        names: &[b"johab", b"cp1361"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Johab),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"iso-2022-jp", b"csiso2022jp"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"iso-2022-jp-1"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese1),
        known_to_the_reference: false,
    },
    NamesOfCharacters {
        names: &[b"iso-2022-jp-2"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese2),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"iso-2022-jp-3"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese3),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"iso-2022-kr"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Korean),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"iso-2022-cn"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Chinese),
        known_to_the_reference: true,
    },
    NamesOfCharacters {
        names: &[b"iso-2022-cn-ext"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::ChineseExtended),
        known_to_the_reference: true,
    },
];
const UNITS_FOR_A_PART_OF_THE_SUBSET: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredCharacters {
    ReadInPlace {
        encoding: Encoding,
        known_to_the_reference: bool,
    },
    ToTranscode {
        characters: CharactersToTranscode,
        known_to_the_reference: bool,
    },
    Unknown,
}

struct NamesOfCharacters {
    names: &'static [&'static [u8]],
    characters: CharactersToTranscode,
    known_to_the_reference: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declaration {
    pub characters: DeclaredCharacters,
    pub ends_at: usize,
}

pub fn declaration_in(document_starts: &[u8]) -> Option<Declaration> {
    let mark = if document_starts.starts_with(BYTE_ORDER_MARK) {
        BYTE_ORDER_MARK.len()
    } else {
        0
    };
    let in_utf_8 = Declaration {
        characters: DeclaredCharacters::ReadInPlace {
            encoding: Encoding::Utf8,
            known_to_the_reference: true,
        },
        ends_at: mark,
    };
    let after_the_mark = document_starts.get(mark..).unwrap_or_default();
    let Some(declaration) = after_the_mark.strip_prefix(DECLARATION_OPENS) else {
        return Some(in_utf_8);
    };
    if !declaration
        .first()
        .is_some_and(|byte| crate::xml::characters::is_space(*byte))
    {
        return Some(in_utf_8);
    }
    let length = declaration.windows(2).position(|ends| ends == b"?>")?;
    Some(Declaration {
        characters: characters_of(declaration.get(..length).unwrap_or_default()),
        ends_at: mark
            .saturating_add(DECLARATION_OPENS.len())
            .saturating_add(length)
            .saturating_add(2),
    })
}

impl StrictReader<'_> {
    pub(super) fn pass_the_declaration(&mut self) -> Result<bool, InputError> {
        let Some(declaration) = declaration_in(self.bytes.at_least(DECLARATION_READ)?) else {
            return Ok(false);
        };
        let (encoding, known_to_the_reference) = match declaration.characters {
            DeclaredCharacters::ReadInPlace {
                encoding,
                known_to_the_reference,
            } => (encoding, known_to_the_reference),
            DeclaredCharacters::ToTranscode {
                characters: CharactersToTranscode::Latin1,
                known_to_the_reference,
            } => (Encoding::HoldsAscii, known_to_the_reference),
            DeclaredCharacters::ToTranscode { .. } | DeclaredCharacters::Unknown => {
                return Ok(false);
            }
        };
        self.encoding = encoding;
        self.is_read_by_the_reference = known_to_the_reference;
        self.bytes.pass(declaration.ends_at);
        Ok(true)
    }

    pub(super) fn document_type(&mut self) -> Result<Event, Broken> {
        let first_of_its_kind = self.place
            == Place::Before {
                a_document_type_was_read: false,
            };
        if !first_of_its_kind || !self.bytes.pass_if_next(DOCUMENT_TYPE_OPENS)? {
            return Err(Broken::Malformed);
        }
        self.pass_spaces()?;
        pass_a_name(&mut self.bytes, self.encoding)?;
        loop {
            match self.pass_up_to_one_of(b"\"'[<>")? {
                quote @ (b'"' | b'\'') => self.pass_a_literal(quote)?,
                b'[' => {
                    self.bytes.pass(1);
                    self.internal_subset()?;
                    self.pass_spaces()?;
                    if self.bytes.pass_if_next(b">")? {
                        break;
                    }
                    return Err(Broken::Malformed);
                }
                b'>' => {
                    self.bytes.pass(1);
                    break;
                }
                _ => return Err(Broken::Malformed),
            }
        }
        if self.entities == Entities::NoneDeclared {
            self.entities = Entities::MayBeDeclared;
        }
        self.place = Place::Before {
            a_document_type_was_read: true,
        };
        Ok(Event::TextBesideMarkup)
    }

    fn internal_subset(&mut self) -> Result<(), Broken> {
        loop {
            self.bytes.charge(UNITS_FOR_A_PART_OF_THE_SUBSET)?;
            self.pass_spaces()?;
            if self.bytes.pass_if_next(b"]")? {
                return Ok(());
            }
            if self.bytes.pass_if_next(b"<!--")? {
                self.pass_until(b"-->")?;
            } else if self.bytes.pass_if_next(b"<?")? {
                self.instruction_in_the_subset()?;
            } else if self.bytes.pass_if_next(b"<!")? {
                self.markup_declaration()?;
            } else if self.bytes.pass_if_next(b"%")? {
                pass_a_name(&mut self.bytes, self.encoding)?;
                if !self.bytes.pass_if_next(b";")? {
                    return Err(Broken::Malformed);
                }
                self.is_read_by_the_reference = false;
            } else {
                return Err(Broken::Malformed);
            }
        }
    }

    fn instruction_in_the_subset(&mut self) -> Result<(), Broken> {
        let mut the_reference_seeks = None;
        loop {
            let stop = self.pass_up_to_one_of(b"?\"'<")?;
            if self.bytes.pass_if_next(b"?>")? {
                break;
            }
            let opens_a_comment = stop == b'<' && self.bytes.pass_if_next(b"<!--")?;
            if !opens_a_comment {
                self.bytes.pass(1);
            }
            the_reference_seeks = match (the_reference_seeks, stop) {
                (None, b'"' | b'\'') => Some(stop),
                (None, _) if opens_a_comment => Some(stop),
                (Some(sought), _) if sought == stop && !opens_a_comment => None,
                (seeks, _) => seeks,
            };
        }
        if the_reference_seeks.is_some() {
            self.is_read_by_the_reference = false;
        }
        Ok(())
    }

    fn markup_declaration(&mut self) -> Result<(), Broken> {
        pass_a_name(&mut self.bytes, self.encoding)?;
        loop {
            match self.pass_up_to_one_of(b"\"'<>")? {
                quote @ (b'"' | b'\'') => self.pass_a_literal(quote)?,
                b'>' => {
                    self.bytes.pass(1);
                    return Ok(());
                }
                _ => return Err(Broken::Malformed),
            }
        }
    }

    fn pass_a_literal(&mut self, quote: u8) -> Result<(), Broken> {
        self.bytes.pass(1);
        loop {
            if self.pass_up_to_one_of(&[quote, b'<'])? == quote {
                self.bytes.pass(1);
                return Ok(());
            }
            self.entities = Entities::MayHoldElements;
            self.bytes.pass(1);
        }
    }

    fn pass_up_to_one_of(&mut self, sought: &[u8]) -> Result<u8, Broken> {
        self.bytes.charge(UNITS_FOR_A_STOP)?;
        loop {
            let rest = self.bytes.rest()?;
            if rest.is_empty() {
                return Err(Broken::Malformed);
            }
            let found = rest
                .iter()
                .position(|byte| sought.contains(byte))
                .and_then(|at| Some((at, *rest.get(at)?)));
            let held = rest.len();
            self.bytes.pass(found.map_or(held, |(at, _)| at));
            if let Some((_, byte)) = found {
                return Ok(byte);
            }
        }
    }

    fn pass_until(&mut self, ends: &[u8]) -> Result<(), Broken> {
        let first = ends.get(..1).unwrap_or_default();
        loop {
            self.pass_up_to_one_of(first)?;
            if self.bytes.pass_if_next(ends)? {
                return Ok(());
            }
            self.bytes.pass(1);
        }
    }
}

fn characters_of(declaration: &[u8]) -> DeclaredCharacters {
    let mut rest = declaration;
    while let Some(from) = rest
        .windows(b"encoding".len())
        .position(|name| name == b"encoding")
    {
        rest = rest
            .get(from.saturating_add(b"encoding".len())..)
            .unwrap_or_default();
        let after = rest.trim_ascii_start();
        let Some(value) = after.strip_prefix(b"=") else {
            continue;
        };
        return value
            .trim_ascii_start()
            .split_first()
            .and_then(|(quote, value)| {
                let length = value.iter().position(|byte| byte == quote)?;
                value.get(..length)
            })
            .map_or(DeclaredCharacters::Unknown, named);
    }
    named(b"utf-8")
}

fn named(encoding: &[u8]) -> DeclaredCharacters {
    let year = encoding.iter().position(|byte| *byte == b':');
    let name = encoding
        .get(..year.unwrap_or(encoding.len()))
        .unwrap_or_default();
    let is_one_of = |names: &[&[u8]]| names.iter().any(|known| name.eq_ignore_ascii_case(known));
    let in_place = |encoding, known_to_the_reference: bool| DeclaredCharacters::ReadInPlace {
        encoding,
        known_to_the_reference: known_to_the_reference && year.is_none(),
    };
    if is_one_of(&[b"utf-8", b"utf8"]) {
        in_place(Encoding::Utf8, true)
    } else if is_one_of(&[b"us-ascii", b"ascii"]) {
        in_place(Encoding::Ascii, true)
    } else if is_one_of(&HOLD_ASCII_AND_ARE_KNOWN_TO_THE_REFERENCE) {
        in_place(Encoding::HoldsAscii, true)
    } else if is_one_of(&HOLD_ASCII_AND_ARE_NOT_KNOWN_TO_THE_REFERENCE) {
        in_place(Encoding::HoldsAscii, false)
    } else {
        TRANSCODED
            .iter()
            .find(|transcoded| is_one_of(transcoded.names))
            .map_or(DeclaredCharacters::Unknown, |transcoded| {
                DeclaredCharacters::ToTranscode {
                    characters: transcoded.characters,
                    known_to_the_reference: transcoded.known_to_the_reference && year.is_none(),
                }
            })
    }
}
