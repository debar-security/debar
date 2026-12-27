use Characters::{Malformed, WellFormed};

use debar_matching::WorkMeter;

use crate::xml::declaration::{Declared, DeclaredCharacters, declaration_in};
use crate::xml::transcoded::one_byte::OneByte;
use crate::xml::transcoded::{Reading, Written};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Characters {
    WellFormed,
    Malformed,
}

type Case = (&'static str, &'static [u8], &'static str, Characters);

fn read_as(name: &str, given: &[u8]) -> (String, Characters) {
    let declared = declaration_in(
        format!("<?xml encoding='{name}'?>").as_bytes(),
        &WorkMeter::unlimited(),
    )
    .unwrap();
    let Declared::Understood(declaration) = declared else {
        panic!("{name}");
    };
    let DeclaredCharacters::ToTranscode { characters, .. } = declaration.characters else {
        panic!("{name}");
    };
    let mut written = Written {
        bytes: Vec::new(),
        some_was_malformed: false,
    };
    let mut reading = Reading::of(characters);
    reading.read(given, &mut written);
    reading.finish(&mut written);
    (
        String::from_utf8(written.bytes).unwrap(),
        if written.some_was_malformed {
            Malformed
        } else {
            WellFormed
        },
    )
}

const CASES: [Case; 102] = [
    (
        "shift_jis",
        b"\x83]]>\\~\xb1",
        "\u{fffd}]>\u{fffd}\u{fffd}\u{fffd}",
        WellFormed,
    ),
    (
        "cp932",
        b"\x83]]>\\~\xb1",
        "\u{fffd}]>\\~\u{fffd}",
        WellFormed,
    ),
    ("sjis", b"\xe0@\x9f\xfc", "\u{fffd}\u{fffd}", WellFormed),
    ("sjis", b"\x83<!", "\u{fffd}<!", Malformed),
    ("sjis", b"\x83", "", Malformed),
    ("sjis", b"\xa0a", "\u{fffd}a", Malformed),
    (
        "gbk",
        b"\x81]]>\xfe\\\x80!",
        "\u{fffd}]>\u{fffd}\u{fffd}!",
        WellFormed,
    ),
    ("gbk", b"\x810\x810", "\u{fffd}0\u{fffd}0", Malformed),
    ("gbk", b"\xffa", "\u{fffd}a", Malformed),
    (
        "gb18030",
        b"\x810\x810<\xb0\xa1",
        "\u{fffd}<\u{fffd}",
        WellFormed,
    ),
    ("gb18030", b"\x810<!", "\u{fffd}<!", Malformed),
    ("gb18030", b"\x810\x81a", "\u{fffd}a", Malformed),
    ("gb18030", b"\x810", "", Malformed),
    (
        "big5",
        b"\xa4]]>\xa4@\x80",
        "\u{fffd}]>\u{fffd}\u{fffd}",
        WellFormed,
    ),
    ("big5-hkscs", b"\x88]]>", "\u{fffd}]>", WellFormed),
    (
        "cp949",
        b"\x81A\x81z\x81\x81",
        "\u{fffd}\u{fffd}\u{fffd}",
        WellFormed,
    ),
    ("cp949", b"\x81[a", "\u{fffd}[a", Malformed),
    (
        "johab",
        b"\x88a\xd9<!--\\~",
        "\u{fffd}\u{fffd}!--\u{fffd}~",
        WellFormed,
    ),
    ("johab", b"\x80a", "\u{fffd}a", Malformed),
    (
        "iso-2022-jp",
        b"\x1b$B<!<!\x1b(Ba",
        "\u{fffd}\u{fffd}a",
        WellFormed,
    ),
    (
        "iso-2022-jp",
        b"\x1b$@<!\n<!",
        "\u{fffd}\n\u{fffd}",
        WellFormed,
    ),
    (
        "iso-2022-jp",
        b"\x1b(Ja\\~\x1b(B\\",
        "a\u{fffd}\u{fffd}\\",
        WellFormed,
    ),
    ("iso-2022-jp", b"a\x1b(I<", "a\u{1b}(I<", Malformed),
    (
        "iso-2022-jp",
        b"\x1b$B0<\x80",
        "\u{fffd}\u{fffd}",
        Malformed,
    ),
    ("iso-2022-jp", b"\x1b$B0", "", Malformed),
    ("iso-2022-jp", b"\x1b$B0\n<", "\u{fffd}\n", Malformed),
    ("iso-2022-jp", b"a\x1b$<b", "a\u{1b}$<b", Malformed),
    ("iso-2022-jp", b"a\x0eb", "a\u{e}b", WellFormed),
    (
        "iso-2022-jp-2",
        b"\x1b$(D0!\x1b$A0!\x1b$(C0!",
        "\u{fffd}\u{fffd}\u{fffd}",
        WellFormed,
    ),
    (
        "iso-2022-jp-2",
        b"\x1b.A\x1b$B0!\x1bNi0!",
        "\u{fffd}\u{fffd}\u{fffd}",
        WellFormed,
    ),
    (
        "iso-2022-jp-2",
        b"\x1b.F\x1bN\x80",
        "\u{fffd}\u{fffd}",
        Malformed,
    ),
    (
        "iso-2022-jp-2",
        b"\x1b(I<!--",
        "\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
        WellFormed,
    ),
    (
        "iso-2022-jp-3",
        b"\x1b(I<!_\x1b(B<",
        "\u{fffd}\u{fffd}\u{fffd}<",
        WellFormed,
    ),
    ("iso-2022-jp-3", b"\x1b(I`", "\u{fffd}", Malformed),
    (
        "iso-2022-jp-3",
        b"\x1b$(O0!\x1b$(P!!\x1b$(Q0!",
        "\u{fffd}\u{fffd}\u{fffd}",
        WellFormed,
    ),
    (
        "iso-2022-kr",
        b"\x1b$)C\x0e0!\x1b$)C0!\x0f<",
        "\u{fffd}\u{fffd}<",
        WellFormed,
    ),
    ("iso-2022-kr", b"\x1b$)C\x0e0! <", "\u{fffd} ", Malformed),
    (
        "iso-2022-cn",
        b"\x1b$)A\x0e<!\x1b$)G<!\n<!",
        "\u{fffd}\u{fffd}\n<!",
        Malformed,
    ),
    ("iso-2022-cn", b"\x1b$*H\x1bN<!<!", "\u{fffd}<!", WellFormed),
    ("iso-2022-cn", b"\x1bO!!", "\u{1b}O!!", Malformed),
    (
        "iso-2022-cn",
        b"\x1b$)A\x0e0!\n\x0e0!\x0f<",
        "\u{fffd}\n\u{fffd}<",
        Malformed,
    ),
    (
        "iso-2022-cn-ext",
        b"\x1b$)E\x0e0!\x0f\x1b$+I\x1bO0!<!",
        "\u{fffd}\u{fffd}<!",
        WellFormed,
    ),
    (
        "iso-2022-cn-ext",
        b"\x1b$+J\x1b$+K\x1b$+L\x1b$+Ma",
        "a",
        WellFormed,
    ),
    ("utf-7", b"+ADw-a+AD4-", "<a>", WellFormed),
    (
        "utf-7",
        b"+ADwAIQ!+-+/////w",
        "<!!+\u{ffff}\u{ffff}",
        WellFormed,
    ),
    ("utf-7", b"+2D3cAA-b", "\u{1f400}b", WellFormed),
    ("utf-7", b"+2D0-b", "\u{fffd}b", Malformed),
    ("utf-7", b"+2D3YPdwA-b", "\u{fffd}\u{1f400}b", Malformed),
    ("utf-7", b"+3AA-b", "\u{fffd}b", Malformed),
    ("utf-7", b"+2D0AYQ-", "\u{fffd}a", Malformed),
    ("utf-7", b"+AD-b", "\u{fffd}b", Malformed),
    ("utf-7", b"+ADx-b", "<\u{fffd}b", Malformed),
    ("utf-7", b"+<b", "<b", WellFormed),
    ("utf-7", b"+AGE!b", "a!b", WellFormed),
    ("utf-7", b"+ADwAPA<", "<<<", WellFormed),
    ("utf-7", b"a\x80b", "a\u{fffd}b", Malformed),
    ("utf-7", b"a+2D0", "a", Malformed),
    ("shift_jis", b"\x1a", "\u{1a}", WellFormed),
    (
        "ibm943",
        b"\x1a\x1c\x7f<",
        "\u{1c}\u{7f}\u{1a}<",
        WellFormed,
    ),
    ("latin1", b"caf\xe9<\x80", "caf\u{e9}<\u{80}", WellFormed),
    ("cp1252", b"\x80\x81a", "\u{20ac}\u{fffd}a", Malformed),
    ("armscii-8", b"\xa5\xa6>", "(\u{bb}>", WellFormed),
    ("ibm1047", b"\x4c\x81\x6e", "<a>", WellFormed),
    ("cp1255", b"\xf9\xcc\xd1a", "\u{fb2c}a", WellFormed),
    ("cp1255", b"\xf9", "\u{5e9}", WellFormed),
    ("cp1258", b"a\xec<", "\u{e1}<", WellFormed),
    ("tcvn", b"\x01\x02", "\u{da}\u{1ee4}", WellFormed),
    (
        "tcvn",
        b"O\xb2\xb3o\xb2\xb3U\xb2\xb3u\xb2\xb3",
        "\u{d5}\u{301}\u{f5}\u{301}\u{168}\u{301}\u{169}\u{301}",
        WellFormed,
    ),
    (
        "tcvn",
        b"\x94\xb3\xe2\xb3\x9f\xb3\xf2\xb3",
        "\u{1e4c}\u{1e4d}\u{1e78}\u{1e79}",
        WellFormed,
    ),
    ("tcvn", b"a\xb3\xb3", "\u{e1}\u{301}", WellFormed),
    ("tcvn", b"\xb3a", "\u{301}a", WellFormed),
    ("cp1258", b"\xa8\xcc\xa8\xec", "\u{1fed}\u{385}", WellFormed),
    ("cp1258", b"\xd3\xde", "\u{1e4c}", WellFormed),
    ("cp1258", b"a\x8a\xec", "a\u{fffd}\u{301}", Malformed),
    ("cp1255", b"\xf9\xd1\xcc", "\u{fb2c}", WellFormed),
    ("cp1255", b"\xe0\xc7\xc7", "\u{fb2e}\u{5b7}", WellFormed),
    ("cp1255", b"\xe1\xc7", "\u{5d1}\u{5b7}", WellFormed),
    ("cp1255", b"\xe0\xd9", "\u{5d0}\u{fffd}", Malformed),
    ("cp1255", b"\xc7\xe0", "\u{5b7}\u{5d0}", WellFormed),
    ("iso-latin-1", b"\xe9\xa4", "\u{e9}\u{a4}", WellFormed),
    ("iso-latin-2", b"\xb1", "\u{105}", WellFormed),
    ("ISO-Latin-2", b"\xb1", "\u{105}", WellFormed),
    ("t.61", b"\xc1a<", "\u{fffd}<", WellFormed),
    ("t.61", b"\xc1<", "\u{fffd}<", Malformed),
    ("t.61", b"\xc1", "", Malformed),
    ("ibm930", b"\x0e\x4c\x6e\x0f\x4c", "\u{fffd}<", WellFormed),
    ("ibm930", b"\x0e\x4c\x0f\x4c", "\u{fffd}<", Malformed),
    ("euc-kr", b"\xb0\xa1<", "\u{fffd}\u{fffd}<", WellFormed),
    ("ucs-2", b"<\0\xff\xfe", "<\u{feff}", WellFormed),
    ("ucs-2be", b"\0<\xd8\0", "<\u{fffd}", Malformed),
    ("unicode", b"\xfe\xff\0<", "<", WellFormed),
    ("unicode", b"\xff\xfe<\0", "<", WellFormed),
    ("unicode", b"<\0\xfe\xff", "<\u{fffe}", WellFormed),
    ("utf-16le", b"\x3d\xd8\x00\xdca\0", "\u{1f400}a", WellFormed),
    ("utf-16be", b"\xd8\x3d\0a", "\u{fffd}a", Malformed),
    ("utf-16be", b"\xd8\x3d", "", Malformed),
    ("utf-16be", b"\xdc\x3d\0a", "\u{fffd}a", Malformed),
    ("utf-16le", b"<\0a", "<", Malformed),
    ("ucs-4", b"\0\0\0<\0\x11\0\0", "<\u{fffd}", Malformed),
    ("wchar_t", b"<\0\0\0", "<", WellFormed),
    ("utf-32", b"\0\0\xfe\xff\0\0\0<", "<", WellFormed),
    (
        "utf-7-imap",
        b"&ADw-+&-&,,,,-",
        "<+&\u{ffff}\u{fffd}",
        Malformed,
    ),
];

#[test]
fn each_encoding_is_read_as_its_own_rules_say() {
    for (name, given, text, characters) in CASES {
        assert_eq!(
            read_as(name, given),
            (text.to_owned(), characters),
            "{name}: {}",
            given.escape_ascii()
        );
    }
}

#[test]
fn every_encoding_of_one_byte_is_found_by_its_names_and_lies_whole_in_the_table() {
    let table = include_bytes!("tables/one_byte.table");
    let names = include_str!("tables/names.table");
    let encodings = usize::from(u16::from_le_bytes([table[0], table[1]]));
    assert_eq!(names.lines().count(), encodings);
    let (rows, halves) = table[2..].split_at(5 * encodings);
    let mut all_names = Vec::new();
    let mut halves_used = 0;
    for (row, names) in rows.chunks(5).zip(names.lines()) {
        for half in row[1..].chunks(2) {
            halves_used = halves_used.max(1 + usize::from(u16::from_le_bytes([half[0], half[1]])));
        }
        for name in names.trim_matches('|').split('|') {
            let encoding = OneByte::named(name.to_uppercase().as_bytes()).unwrap();
            assert_eq!(
                encoding.every_character_is_known(),
                !matches!(row[0], 1 | 2),
                "{name}"
            );
            all_names.push(name);
        }
    }
    assert_eq!(halves.len(), 256 * halves_used);
    let count = all_names.len();
    all_names.sort_unstable();
    all_names.dedup();
    assert_eq!(all_names.len(), count);
    for unknown in ["", "|", "cp1252|", "\n", "latin", "iso-10646-ucs-2"] {
        assert_eq!(OneByte::named(unknown.as_bytes()), None, "{unknown:?}");
    }
}
