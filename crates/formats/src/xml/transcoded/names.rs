use crate::xml::characters::Encoding;
use crate::xml::declaration::DeclaredCharacters;
use crate::xml::transcoded::CharactersToTranscode;
use crate::xml::transcoded::one_byte::OneByte;
use crate::xml::transcoded::switches::SwitchingFamily;
use crate::xml::transcoded::two_bytes::TwoByteFamily;
use crate::xml::transcoded::utf_7::Utf7Family;
use crate::xml::transcoded::wide::Wide;

const HOLD_ASCII_AND_ARE_NOT_KNOWN_TO_THE_REFERENCE: [&[u8]; 44] = [
    b"iso-10646-ucs-2",
    b"cesu-8",
    b"x-mac-roman",
    b"x-mac-cyrillic",
    b"x-mac-ce",
    b"x-macroman",
    b"mac-roman",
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
const FAMILIES: [Family; 31] = [
    Family {
        names: &[b"utf-7", b"utf7"],
        characters: CharactersToTranscode::Utf7(Utf7Family::OfText),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"utf-7-imap"],
        characters: CharactersToTranscode::Utf7(Utf7Family::OfMailboxes),
        known_to_the_reference: true,
    },
    Family {
        names: &[
            b"shift_jis",
            b"shift-jis",
            b"sjis",
            b"ms_kanji",
            b"csshiftjis",
            b"shift_jisx0213",
            b"shiftjisx0213",
        ],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::ShiftJis),
        known_to_the_reference: true,
    },
    Family {
        names: &[
            b"cp932",
            b"cswindows31j",
            b"ms932",
            b"sjis-open",
            b"sjis-win",
            b"windows-31j",
        ],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::ShiftJisOfWindows),
        known_to_the_reference: true,
    },
    Family {
        names: &[
            b"ibm943",
            b"ibm-943",
            b"csibm943",
            b"ibm932",
            b"ibm-932",
            b"csibm932",
        ],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::ShiftJisOfIbm),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"shiftjis", b"x-sjis", b"x-shift-jis"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::ShiftJisOfWindows),
        known_to_the_reference: false,
    },
    Family {
        names: &[b"gbk", b"cp936", b"gb13000", b"ms936", b"windows-936"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Gbk),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"x-gbk"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Gbk),
        known_to_the_reference: false,
    },
    Family {
        names: &[b"gb18030"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Gb18030),
        known_to_the_reference: true,
    },
    Family {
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
    Family {
        names: &[b"csbig5", b"x-big5"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Big5),
        known_to_the_reference: false,
    },
    Family {
        names: &[b"uhc", b"cp949", b"mscp949", b"osf100203b5"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Uhc),
        known_to_the_reference: true,
    },
    Family {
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
    Family {
        names: &[b"johab", b"cp1361", b"mscp1361"],
        characters: CharactersToTranscode::OfTwoBytes(TwoByteFamily::Johab),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"iso-2022-jp", b"csiso2022jp", b"iso2022jp"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"iso-2022-jp-1"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese1),
        known_to_the_reference: false,
    },
    Family {
        names: &[b"iso-2022-jp-2", b"csiso2022jp2", b"iso2022jp2"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese2),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"iso-2022-jp-3"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Japanese3),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"iso-2022-kr", b"csiso2022kr", b"iso2022kr"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Korean),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"iso-2022-cn", b"csiso2022cn", b"iso2022cn"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::Chinese),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"iso-2022-cn-ext", b"iso2022cnext"],
        characters: CharactersToTranscode::AmongSwitches(SwitchingFamily::ChineseExtended),
        known_to_the_reference: true,
    },
    Family {
        names: &[
            b"euc-jp",
            b"eucjp",
            b"csgb2312",
            b"euc-cn",
            b"euccn",
            b"gb2312",
            b"cn-gb",
            b"euc-kr",
            b"euckr",
            b"cseuckr",
            b"euc-tw",
            b"euctw",
            b"euc-jisx0213",
            b"cseucpkdfmtjapanese",
            b"euc-jp-ms",
            b"eucjp-ms",
            b"eucjp-open",
            b"eucjp-win",
            b"ujis",
            b"osf00030010",
            b"osf0004000a",
            b"osf0005000a",
            b"tscii",
        ],
        characters: CharactersToTranscode::OnlyPastAscii,
        known_to_the_reference: true,
    },
    Family {
        names: &[b"x-euc-jp", b"x-euc-kr"],
        characters: CharactersToTranscode::OnlyPastAscii,
        known_to_the_reference: false,
    },
    Family {
        names: &[
            b"ucs-2",
            b"ucs-2le",
            b"ucs2",
            b"unicodelittle",
            b"osf00010100",
            b"osf00010101",
            b"osf00010102",
        ],
        characters: CharactersToTranscode::Wide(Wide::UCS_2_LEAST_FIRST),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"ucs-2be", b"unicodebig"],
        characters: CharactersToTranscode::Wide(Wide::UCS_2_MOST_FIRST),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"unicode", b"csunicode"],
        characters: CharactersToTranscode::Wide(Wide::UCS_2_BY_ITS_MARK),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"utf-16le", b"utf16le"],
        characters: CharactersToTranscode::Wide(Wide::UTF_16_LEAST_FIRST),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"utf-16be", b"utf16be"],
        characters: CharactersToTranscode::Wide(Wide::UTF_16_MOST_FIRST),
        known_to_the_reference: true,
    },
    Family {
        names: &[
            b"ucs-4",
            b"ucs-4be",
            b"ucs4",
            b"csucs4",
            b"iso-10646",
            b"osf00010104",
            b"osf00010105",
            b"osf00010106",
            b"utf-32be",
            b"utf32be",
        ],
        characters: CharactersToTranscode::Wide(Wide::UTF_32_MOST_FIRST),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"ucs-4le", b"utf-32le", b"utf32le", b"wchar_t"],
        characters: CharactersToTranscode::Wide(Wide::UTF_32_LEAST_FIRST),
        known_to_the_reference: true,
    },
    Family {
        names: &[b"utf-32", b"utf32"],
        characters: CharactersToTranscode::Wide(Wide::UTF_32_BY_ITS_MARK),
        known_to_the_reference: true,
    },
];

const LONGEST_NAME_OF_AN_ENCODING: usize = 64;

struct Family {
    names: &'static [&'static [u8]],
    characters: CharactersToTranscode,
    known_to_the_reference: bool,
}

pub fn characters_named(encoding: &[u8]) -> DeclaredCharacters {
    if encoding.len() > LONGEST_NAME_OF_AN_ENCODING {
        return DeclaredCharacters::Unknown;
    }
    let year = encoding.iter().position(|byte| *byte == b':');
    let name = encoding
        .get(..year.unwrap_or(encoding.len()))
        .unwrap_or_default();
    let is_one_of = |names: &[&[u8]]| names.iter().any(|known| name.eq_ignore_ascii_case(known));
    let in_place = |encoding, known_to_the_reference: bool| DeclaredCharacters::ReadInPlace {
        encoding,
        known_to_the_reference: known_to_the_reference && year.is_none(),
    };
    if is_one_of(&[b"utf-8", b"utf8", b"iso-ir-193", b"osf05010001"]) {
        in_place(Encoding::Utf8, true)
    } else if is_one_of(&[b"us-ascii", b"ascii"]) {
        in_place(Encoding::Ascii, true)
    } else if is_one_of(&[b"utf-16", b"utf16"]) {
        DeclaredCharacters::Utf16
    } else if is_one_of(&HOLD_ASCII_AND_ARE_NOT_KNOWN_TO_THE_REFERENCE) {
        in_place(Encoding::HoldsAscii, false)
    } else if let Some(family) = FAMILIES.iter().find(|family| is_one_of(family.names)) {
        DeclaredCharacters::ToTranscode {
            characters: family.characters,
            known_to_the_reference: family.known_to_the_reference && year.is_none(),
        }
    } else if let Some(encoding) = OneByte::named(name_the_library_knows(name)) {
        DeclaredCharacters::ToTranscode {
            characters: CharactersToTranscode::OneByte(encoding),
            known_to_the_reference: year.is_none(),
        }
    } else {
        DeclaredCharacters::Unknown
    }
}

const NAMES_THE_REFERENCE_MAPS_ITSELF: [(&[u8], &[u8]); 2] = [
    (b"iso-latin-1", b"iso-8859-1"),
    (b"iso-latin-2", b"iso-8859-2"),
];

fn name_the_library_knows(name: &[u8]) -> &[u8] {
    NAMES_THE_REFERENCE_MAPS_ITSELF
        .iter()
        .find(|(said, _)| name.eq_ignore_ascii_case(said))
        .map_or(name, |(_, known)| *known)
}
