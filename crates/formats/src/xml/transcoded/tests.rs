use Characters::{Malformed, WellFormed};

use crate::xml::strict::prolog::{DeclaredCharacters, declaration_in};
use crate::xml::transcoded::{Reading, Written};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Characters {
    WellFormed,
    Malformed,
}

type Case = (&'static str, &'static [u8], &'static str, Characters);

fn read_as(name: &str, given: &[u8]) -> (String, Characters) {
    let declared = declaration_in(format!("<?xml encoding='{name}'?>").as_bytes()).unwrap();
    let DeclaredCharacters::ToTranscode { characters, .. } = declared.characters else {
        panic!("{name}");
    };
    let mut written = Written {
        bytes: Vec::new(),
        some_was_malformed: false,
    };
    let mut reading = Reading::of(characters);
    reading.read(given, &mut written);
    (
        String::from_utf8(written.bytes).unwrap(),
        if written.some_was_malformed || !reading.is_between_characters() {
            Malformed
        } else {
            WellFormed
        },
    )
}

const CASES: [Case; 57] = [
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
