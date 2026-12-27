use std::borrow::Cow;

use crate::beyond_ascii::CharacterSet;

const SINGLE_BYTES: CharacterSet = CharacterSet(0);
const PAIRS: CharacterSet = CharacterSet(1);
const HALVES_OF_FOUR_BYTES: CharacterSet = CharacterSet(2);

#[derive(Clone, Copy)]
enum Sequences {
    WithoutAscii,
    ShiftJis,
    TwoOrFourBytes,
    Johab,
    AccentBeforeItsLetter,
}

impl Sequences {
    const fn length_of_the_one_at_the_start_of(self, bytes: &[u8]) -> usize {
        match (self, bytes) {
            (Self::ShiftJis, [0x81..=0x9f | 0xe0..=0xfc, 0x40..=0x7e | 0x80..=0xfc, ..])
            | (Self::TwoOrFourBytes, [0x81..=0xfe, 0x40..=0x7e | 0x80..=0xfe, ..])
            | (Self::Johab, [0x84..=0xf9, 0x31..=0x7e | 0x81..=0xfe, ..])
            | (Self::AccentBeforeItsLetter, [0xc1..=0xcf, b' ' | b'A'..=b'Z' | b'a'..=b'z', ..]) => {
                2
            }
            (Self::TwoOrFourBytes, [0x81..=0xfe, b'0'..=b'9', 0x81..=0xfe, b'0'..=b'9', ..]) => 4,
            _ => 1,
        }
    }
}

pub struct AsciiExtension {
    names: &'static str,
    bytes_beyond_ascii: &'static [u8],
    other_ascii_bytes: &'static [(u8, char)],
    sequences: Sequences,
}

pub fn ascii_extension_named(name: &str) -> Option<&'static AsciiExtension> {
    ASCII_EXTENSIONS.iter().find(|encoding| {
        encoding
            .names
            .split(' ')
            .any(|known| known.eq_ignore_ascii_case(name))
    })
}

impl AsciiExtension {
    pub fn ascii_characters_of<'b>(&self, document: &'b [u8]) -> Cow<'b, str> {
        if self.bytes_beyond_ascii.is_empty()
            && self.other_ascii_bytes.is_empty()
            && let Ok(text) = str::from_utf8(document)
            && text.is_ascii()
        {
            return Cow::Borrowed(text);
        }
        let mut text = String::with_capacity(document.len());
        let mut rest = document;
        while let Some(byte) = rest.first() {
            let length = self.sequences.length_of_the_one_at_the_start_of(rest);
            let (sequence, behind) = rest.split_at_checked(length).unwrap_or((rest, &[]));
            match *sequence {
                [first, second] => text.push(pair_beyond_ascii(PAIRS, [first, second])),
                [first, second, third, fourth] => text.extend(
                    [[first, second], [third, fourth]]
                        .map(|half| pair_beyond_ascii(HALVES_OF_FOUR_BYTES, half)),
                ),
                _ => text.push(self.character(*byte)),
            }
            rest = behind;
        }
        Cow::Owned(text)
    }

    fn character(&self, byte: u8) -> char {
        let other = self
            .other_ascii_bytes
            .iter()
            .find(|(other_byte, _)| *other_byte == byte);
        match other {
            Some((_, character)) => *character,
            None if byte.is_ascii() && !self.bytes_beyond_ascii.contains(&byte) => char::from(byte),
            None => SINGLE_BYTES.character(u16::from(byte)),
        }
    }
}

fn pair_beyond_ascii(set: CharacterSet, bytes: [u8; 2]) -> char {
    set.character(u16::from_be_bytes(bytes))
}

const ASCII_EXTENSIONS: [AsciiExtension; 37] = [
    AsciiExtension {
        names: "1046 437 850 851 852 855 857 858 860 861 862 863 865 866 866NAV 869 874 8859_1 \
                8859_2 8859_3 8859_4 8859_5 8859_6 8859_7 8859_8 8859_9 904 ANSI_X3.4 \
                ANSI_X3.4-1968 ANSI_X3.4-1986 ARABIC ASCII ASMO-708 BALTIC CN-GB CP-AR CP-GR CP-HU \
                CP10007 CP1004 CP1008 CP1046 CP1089 CP1124 CP1125 CP1129 CP1162 CP1163 CP1167 \
                CP1250 CP1251 CP1252 CP1253 CP1254 CP1255 CP1256 CP1257 CP1258 CP1282 CP367 CP437 \
                CP4909 CP5347 CP737 CP770 CP771 CP772 CP773 CP774 CP775 CP813 CP819 CP850 CP851 \
                CP852 CP855 CP857 CP858 CP860 CP861 CP862 CP863 CP865 CP866 CP866NAV CP868 CP869 \
                CP874 CP891 CP901 CP902 CP903 CP904 CP912 CP915 CP916 CP920 CP921 CP922 CP9448 \
                CPIBM861 CSASCII CSDECMCS CSEUCKR CSEUCPKDFMTJAPANESE CSGB2312 CSHPROMAN8 \
                CSIBM1008 CSIBM1124 CSIBM1129 CSIBM11621162 CSIBM1163 CSIBM1167 CSIBM4909 \
                CSIBM5347 CSIBM851 CSIBM855 CSIBM857 CSIBM860 CSIBM863 CSIBM865 CSIBM866 CSIBM868 \
                CSIBM869 CSIBM891 CSIBM901 CSIBM902 CSIBM903 CSIBM904 CSIBM921 CSIBM922 CSIBM9448 \
                CSISO10367BOX CSISO111ECMACYRILLIC CSISO143IECP271 CSISO153GOST1976874 CSISOLATIN1 \
                CSISOLATIN2 CSISOLATIN3 CSISOLATIN4 CSISOLATIN5 CSISOLATIN6 CSISOLATINARABIC \
                CSISOLATINCYRILLIC CSISOLATINGREEK CSISOLATINHEBREW CSKOI8R CSMACINTOSH \
                CSPC775BALTIC CSPC850MULTILINGUAL CSPC858MULTILINGUAL CSPC862LATINHEBREW \
                CSPC8CODEPAGE437 CSPCP852 CWI CWI-2 CYRILLIC DEC DEC-MCS DECMCS ECMA-114 ECMA-118 \
                ECMA-128 ECMA-CYRILLIC ECMACYRILLIC ELOT_928 EUC-CN EUC-JISX0213 EUC-JP EUC-JP-MS \
                EUC-KR EUC-TW EUCCN EUCJP EUCJP-MS EUCJP-OPEN EUCJP-WIN EUCKR EUCTW GB2312 \
                GEORGIAN-ACADEMY GEORGIAN-PS GOST_19768 GOST_19768-74 GOST_1976874 GREEK GREEK8 \
                HEBREW HP-GREEK8 HP-ROMAN8 HP-ROMAN9 HP-THAI8 HP-TURKISH8 HPGREEK8 HPROMAN8 \
                HPROMAN9 HPTHAI8 HPTURKISH8 IBM-1008 IBM-1046 IBM-1124 IBM-1129 IBM-1162 IBM-1163 \
                IBM-1167 IBM-4909 IBM-5347 IBM-901 IBM-902 IBM-921 IBM-922 IBM-9448 IBM1004 \
                IBM1008 IBM1046 IBM1089 IBM1124 IBM1129 IBM1162 IBM1163 IBM1167 IBM367 IBM437 \
                IBM4909 IBM5347 IBM775 IBM813 IBM819 IBM848 IBM850 IBM851 IBM852 IBM855 IBM857 \
                IBM858 IBM860 IBM861 IBM862 IBM863 IBM865 IBM866 IBM866NAV IBM868 IBM869 IBM874 \
                IBM891 IBM901 IBM902 IBM903 IBM904 IBM912 IBM915 IBM916 IBM920 IBM921 IBM922 \
                IBM9448 IEC_P27-1 IEC_P271 ISO-8859-1 ISO-8859-10 ISO-8859-11 ISO-8859-13 \
                ISO-8859-14 ISO-8859-15 ISO-8859-16 ISO-8859-2 ISO-8859-3 ISO-8859-4 ISO-8859-5 \
                ISO-8859-6 ISO-8859-7 ISO-8859-8 ISO-8859-9 ISO-8859-9E ISO-CELTIC ISO-IR-100 \
                ISO-IR-101 ISO-IR-109 ISO-IR-110 ISO-IR-111 ISO-IR-126 ISO-IR-127 ISO-IR-138 \
                ISO-IR-143 ISO-IR-144 ISO-IR-148 ISO-IR-153 ISO-IR-155 ISO-IR-157 ISO-IR-166 \
                ISO-IR-179 ISO-IR-197 ISO-IR-199 ISO-IR-203 ISO-IR-209 ISO-IR-226 ISO-IR-6 \
                ISO-LATIN-1 ISO-LATIN-2 ISO646-US ISO8859-1 ISO8859-10 ISO8859-11 ISO8859-13 \
                ISO8859-14 ISO8859-15 ISO8859-16 ISO8859-2 ISO8859-3 ISO8859-4 ISO8859-5 ISO8859-6 \
                ISO8859-7 ISO8859-8 ISO8859-9 ISO8859-9E ISO88591 ISO885910 ISO885911 ISO885913 \
                ISO885914 ISO885915 ISO885916 ISO88592 ISO88593 ISO88594 ISO88595 ISO88596 \
                ISO88597 ISO88598 ISO88599 ISO88599E ISO_10367-BOX ISO_10367BOX ISO_646.IRV:1991 \
                ISO_8859-1 ISO_8859-10 ISO_8859-10:1992 ISO_8859-14 ISO_8859-14:1998 ISO_8859-15 \
                ISO_8859-15:1998 ISO_8859-16 ISO_8859-16:2001 ISO_8859-1:1987 ISO_8859-2 \
                ISO_8859-2:1987 ISO_8859-3 ISO_8859-3:1988 ISO_8859-4 ISO_8859-4:1988 ISO_8859-5 \
                ISO_8859-5:1988 ISO_8859-6 ISO_8859-6:1987 ISO_8859-7 ISO_8859-7:1987 \
                ISO_8859-7:2003 ISO_8859-8 ISO_8859-8:1988 ISO_8859-9 ISO_8859-9:1989 ISO_8859-9E \
                KOI-8 KOI8 KOI8-R KOI8-RU KOI8-T KOI8-U KOI8R KOI8U L1 L10 L2 L3 L4 L5 L6 L7 L8 \
                LATIN-9 LATIN1 LATIN10 LATIN2 LATIN3 LATIN4 LATIN5 LATIN6 LATIN7 LATIN8 LATIN9 MAC \
                MAC-CENTRALEUROPE MAC-CYRILLIC MAC-IS MAC-SAMI MAC-UK MACCYRILLIC MACINTOSH MACIS \
                MACUK MACUKRAINIAN MIK MS-ANSI MS-ARAB MS-CYRL MS-EE MS-GREEK MS-HEBR \
                MS-MAC-CYRILLIC MS-TURK MSMACCYRILLIC OS2LATIN1 OSF00010001 OSF00010002 \
                OSF00010003 OSF00010004 OSF00010005 OSF00010006 OSF00010007 OSF00010008 \
                OSF00010009 OSF0001000A OSF00010020 OSF00030010 OSF0004000A OSF0005000A \
                OSF10010001 OSF10010004 OSF10010006 OSF100201B5 OSF10020352 OSF10020354 \
                OSF10020357 OSF10020359 OSF1002035D OSF1002035E OSF1002035F OSF10020364 \
                OSF10020365 OSF1002037B OSF10020387 OSF10020388 PT154 R8 R9 RK1048 ROMAN8 ROMAN9 \
                RUSCII STRK1048-2002 ST_SEV_358-88 THAI8 TIS-620 TIS620 TIS620-0 TIS620.2529-1 \
                TIS620.2533-0 TS-5881 TSCII TURKISH8 UJIS US US-ASCII WIN-SAMI-2 WINBALTRIM \
                WINDOWS-1250 WINDOWS-1251 WINDOWS-1252 WINDOWS-1253 WINDOWS-1254 WINDOWS-1255 \
                WINDOWS-1256 WINDOWS-1257 WINDOWS-1258 WINDOWS-874 WINSAMI2 WS2",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CA CSA7-1 CSA7-2 CSA_Z243.4-1985-1 CSA_Z243.4-1985-2 CSA_Z243.419851 \
                CSA_Z243.419852 CSISO121CANADIAN1 CSISO122CANADIAN2 CSISO141JUSIB1002 CSNATSSEFI \
                ISO-IR-121 ISO-IR-122 ISO-IR-141 ISO-IR-8-1 ISO646-CA ISO646-CA2 ISO646-YU JS \
                JUS_I.B1.002 NATS-SEFI NATSSEFI YU",
        bytes_beyond_ascii: b"@[\\]^`{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "856 CP1161 CP856 CP9066 CSIBM1161 CSIBM856 CSIBM9066 IBM-1161 IBM-856 IBM-9066 \
                IBM1161 IBM856 IBM9066",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[(0x1a, '\u{1c}'), (0x1c, '\u{7f}'), (0x7f, '\u{1a}')],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO15ITALIAN CSISO69FRENCH FR ISO-IR-15 ISO-IR-69 ISO646-FR ISO646-IT IT \
                NF_Z_62-010 NF_Z_62010",
        bytes_beyond_ascii: b"#@[\\]`{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO16PORTUGESE CSISO21GERMAN DE DIN_66003 ISO-IR-16 ISO-IR-21 ISO646-DE \
                ISO646-PT PT",
        bytes_beyond_ascii: b"@[\\]{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO10SWEDISH FI ISO-IR-10 ISO646-FI ISO646-SE SE SEN_850200_B SS636127",
        bytes_beyond_ascii: b"$[\\]{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO151CUBA CUBA ISO-IR-151 ISO646-CU NC_NC00-10 NC_NC00-10:81 NC_NC0010",
        bytes_beyond_ascii: b"$[\\^{|~",
        other_ascii_bytes: &[(0x7d, '[')],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO60DANISHNORWEGIAN CSISO60NORWEGIAN1 ISO-IR-60 ISO646-NO NO NS_4551-1 NS_45511",
        bytes_beyond_ascii: b"[\\]{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "BS_4730 CSISO4UNITEDKINGDOM GB ISO-IR-4 ISO646-GB UK",
        bytes_beyond_ascii: b"#~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CN CSISO58GB1988 GB_1988-80 GB_198880 ISO-IR-57 ISO646-CN",
        bytes_beyond_ascii: b"$~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO14JISC6220RO ISO-IR-14 ISO646-JP JIS_C6220-1969-RO JIS_C62201969RO JP",
        bytes_beyond_ascii: b"\\~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO25FRENCH ISO-IR-25 ISO646-FR1 NF_Z_62-010_(1973) NF_Z_62-010_1973 \
                NF_Z_62010_1973",
        bytes_beyond_ascii: b"#@[\\]{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO61NORWEGIAN2 ISO-IR-61 ISO646-NO2 NO2 NS_4551-2 NS_45512",
        bytes_beyond_ascii: b"#[\\]{|}",
        other_ascii_bytes: &[(0x7e, '|')],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO92JISC62991984B ISO-IR-92 ISO646-JP-OCR-B JIS_C6229-1984-B JIS_C62291984B \
                JP-OCR-B",
        bytes_beyond_ascii: b"[\\]",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "864 CP864 CSIBM864 IBM864 OSF10020360",
        bytes_beyond_ascii: b"%",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO11SWEDISHFORNAMES ISO-IR-11 ISO646-SE2 SE2 SEN_850200_C",
        bytes_beyond_ascii: b"$@[\\]^`{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO646DANISH DK DS2089 DS_2089 ISO646-DK",
        bytes_beyond_ascii: b"[\\]{|}",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO86HUNGARIAN HU ISO-IR-86 ISO646-HU MSZ_7795.3",
        bytes_beyond_ascii: b"$@[\\]`{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CP1133 CSIBM1133 IBM-1133 IBM1133",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[(0xdf, 'k')],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO17SPANISH ES ISO-IR-17 ISO646-ES",
        bytes_beyond_ascii: b"#@[\\]{|}",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO84PORTUGUESE2 ISO-IR-84 ISO646-PT2 PT2",
        bytes_beyond_ascii: b"@[\\]{|}",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO85SPANISH2 ES2 ISO-IR-85 ISO646-ES2",
        bytes_beyond_ascii: b"@[\\]^{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSNATSDANO ISO-IR-9-1 NATS-DANO NATSDANO",
        bytes_beyond_ascii: b"\"#@[\\]^`{|}~",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "TCVN TCVN-5712 TCVN5712-1 TCVN5712-1:1993",
        bytes_beyond_ascii: b"\x01\x02\x04\x05\x06\x11\x12\x13\x14\x15\x16\x17",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSISO139CSN369103 CSN_369103 ISO-IR-139",
        bytes_beyond_ascii: b"$",
        other_ascii_bytes: &[(0xa4, '$')],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSKSC5636 ISO646-KR KSC5636",
        bytes_beyond_ascii: b"\\",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "ARMSCII-8 ARMSCII8",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[
            (0xa4, ')'),
            (0xa5, '('),
            (0xa9, '.'),
            (0xab, ','),
            (0xac, '-'),
        ],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "ISIRI-3342 ISIRI3342",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[
            (0x81, '\u{1}'),
            (0x82, '\u{2}'),
            (0x83, '\u{3}'),
            (0x84, '\u{4}'),
            (0x85, '\u{5}'),
            (0x86, '\u{6}'),
            (0x87, '\u{7}'),
            (0x88, '\u{8}'),
            (0x89, '\t'),
            (0x8a, '\n'),
            (0x8b, '\u{b}'),
            (0x8c, '\u{c}'),
            (0x8d, '\r'),
            (0x8e, '\u{e}'),
            (0x8f, '\u{f}'),
            (0x90, '\u{10}'),
            (0x91, '\u{11}'),
            (0x92, '\u{12}'),
            (0x93, '\u{13}'),
            (0x94, '\u{14}'),
            (0x95, '\u{15}'),
            (0x96, '\u{16}'),
            (0x97, '\u{17}'),
            (0x98, '\u{18}'),
            (0x99, '\u{19}'),
            (0x9a, '\u{1a}'),
            (0x9b, '\u{1b}'),
            (0x9c, '\u{1c}'),
            (0x9d, '\u{1d}'),
            (0x9e, '\u{1e}'),
            (0x9f, '\u{1f}'),
            (0xa0, ' '),
            (0xa3, '!'),
            (0xa6, '.'),
            (0xa8, ')'),
            (0xa9, '('),
            (0xab, '+'),
            (0xad, '-'),
            (0xaf, '/'),
            (0xba, ':'),
            (0xbc, '<'),
            (0xbd, '='),
            (0xbe, '>'),
            (0xe2, ']'),
            (0xe3, '['),
            (0xe4, '}'),
            (0xe5, '{'),
            (0xe8, '*'),
            (0xea, '|'),
            (0xeb, '\\'),
            (0xff, '\u{7f}'),
        ],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "VISCII",
        bytes_beyond_ascii: b"\x02\x05\x06\x14\x19\x1e",
        other_ascii_bytes: &[],
        sequences: Sequences::WithoutAscii,
    },
    AsciiExtension {
        names: "CSSHIFTJIS MS_KANJI SHIFT-JIS SHIFTJISX0213 SHIFT_JIS SHIFT_JISX0213 SJIS",
        bytes_beyond_ascii: b"\\~",
        other_ascii_bytes: &[],
        sequences: Sequences::ShiftJis,
    },
    AsciiExtension {
        names: "CP932 CSWINDOWS31J MS932 SJIS-OPEN SJIS-WIN WINDOWS-31J",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[],
        sequences: Sequences::ShiftJis,
    },
    AsciiExtension {
        names: "CSIBM932 CSIBM943 IBM-932 IBM-943 IBM932 IBM943",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[(0x1a, '\u{1c}'), (0x1c, '\u{7f}'), (0x7f, '\u{1a}')],
        sequences: Sequences::ShiftJis,
    },
    AsciiExtension {
        names: "BIG-5 BIG-FIVE BIG5 BIG5-HKSCS BIG5HKSCS BIGFIVE CN-BIG5 CP936 CP949 CP950 GB13000 \
                GB18030 GBK MS936 MSCP949 OSF100203B5 UHC WINDOWS-936",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[],
        sequences: Sequences::TwoOrFourBytes,
    },
    AsciiExtension {
        names: "CP1361 JOHAB MSCP1361",
        bytes_beyond_ascii: b"\\",
        other_ascii_bytes: &[],
        sequences: Sequences::Johab,
    },
    AsciiExtension {
        names: "ANSI_X3.110 ANSI_X3.110-1983 CSA_T500 CSA_T500-1983 CSISO103T618BIT CSISO99NAPLPS \
                ISO-IR-103 ISO-IR-99 NAPLPS T.61 T.61-8BIT T.618BIT",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[(0xa4, '$'), (0xa6, '#')],
        sequences: Sequences::AccentBeforeItsLetter,
    },
    AsciiExtension {
        names: "CSISO90 ISO-IR-90 ISO_6937-2 ISO_6937-2:1983 ISO_69372",
        bytes_beyond_ascii: b"$",
        other_ascii_bytes: &[(0xa4, '$'), (0xa6, '#')],
        sequences: Sequences::AccentBeforeItsLetter,
    },
    AsciiExtension {
        names: "ISO-IR-156 ISO6937 ISO_6937 ISO_6937:1992",
        bytes_beyond_ascii: b"",
        other_ascii_bytes: &[],
        sequences: Sequences::AccentBeforeItsLetter,
    },
];

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn read_as(encoding: &str, bytes: &[u8]) -> String {
        ascii_extension_named(encoding)
            .unwrap()
            .ascii_characters_of(bytes)
            .replace(|character: char| !character.is_ascii(), "_")
    }

    #[test]
    fn a_pair_begins_and_ends_with_each_byte_of_its_ranges_and_no_other() {
        let holds = |ranges: &[(u8, u8)], byte: u8| {
            ranges
                .iter()
                .any(|(first, last)| (*first..=*last).contains(&byte))
        };
        for (encodings, leads, trails) in [
            (
                ["SHIFT_JIS", "CP932"].as_slice(),
                [(0x81, 0x9f), (0xe0, 0xfc)].as_slice(),
                [(0x40, 0x7e), (0x80, 0xfc)].as_slice(),
            ),
            (
                &["BIG5", "GBK", "UHC", "GB18030"],
                &[(0x81, 0xfe)],
                &[(0x40, 0x7e), (0x80, 0xfe)],
            ),
            (&["JOHAB"], &[(0x84, 0xf9)], &[(0x31, 0x7e), (0x81, 0xfe)]),
        ] {
            for encoding in encodings {
                for lead in 0x80..=0xff {
                    for trail in 0..=0xff {
                        let is_pair = holds(leads, lead) && holds(trails, trail);
                        let read = read_as(encoding, &[lead, trail]);
                        assert_eq!(
                            read.chars().count(),
                            if is_pair { 1 } else { 2 },
                            "{encoding} {lead:x} {trail:x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn four_bytes_of_gb_18030_are_read_together() {
        for (bytes, read) in [
            (b"a\x81\x30\x81\x30b".as_slice(), "a__b"),
            (b"a\xfe\x39\xfe\x39b", "a__b"),
            (b"a\x81\x30\x81\x30\x81\x30\x81\x30b", "a____b"),
            (b"a\x81\x30\x81b", "a_0_"),
            (b"a\x81\x30b", "a_0b"),
        ] {
            assert_eq!(read_as("GB18030", bytes), read, "{bytes:x?}");
        }
    }

    #[test]
    fn a_byte_stands_for_the_character_its_encoding_gives_it() {
        for (encoding, bytes, read) in [
            (
                "ISIRI-3342",
                b"\xa0\xa3\xa6\xa8\xa9\xab\xad\xaf\xba\xbc\xbd\xbe\xe2\xe3\xe4\xe5\xe8\xea\xeb"
                    .as_slice(),
                " !.)(+-/:<=>][}{*|\\",
            ),
            ("ISIRI-3342", b"\xa1\xbb\xe1\xf0", "____"),
            ("ARMSCII-8", b"\xa4\xa5\xa9\xab\xac\xa3", ")(.,-_"),
            ("CP1133", b"k\xdf\xde", "kk_"),
            ("CUBA", b"$[\\]^`{|}~", "___]_`__[_"),
            ("ISO646-NO2", b"#[\\]{|}~", "_______|"),
            ("CSN_369103", b"$\xa4", "_$"),
            ("T.61", b"\xa4\xa6\xa5", "$#_"),
            ("ISO_6937-2", b"$\xa4\xa6", "_$#"),
            ("IBM932", b"\x1a\x1c\x7f", "\u{1c}\u{7f}\u{1a}"),
            ("IBM856", b"\x1a\x1c\x7f", "\u{1c}\u{7f}\u{1a}"),
        ] {
            assert_eq!(read_as(encoding, bytes), read, "{encoding}");
        }
    }

    #[test]
    fn an_accent_takes_the_letter_or_space_behind_it() {
        for letter in 0..=0x7f_u8 {
            let is_taken = letter == b' ' || letter.is_ascii_alphabetic();
            for accent in [0xc1, 0xcf] {
                assert_eq!(
                    read_as("ISO6937", &[accent, letter]).chars().count(),
                    if is_taken { 1 } else { 2 },
                    "{accent:x} {letter:x}"
                );
            }
        }
        assert_eq!(read_as("ISO6937", b"\xc0a\xd0a"), "_a_a");
    }
}
