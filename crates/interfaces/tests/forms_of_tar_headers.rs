#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;

use debar_formats::TAR_ARCHIVES;
use debar_scan::{NotScannedRecords, Verdict};
use scans_by_one_module::{EveryObject, scanned_before};
use tar_archive::Entry;

const BLOCK: usize = 512;
const NAME: &[u8] = b"entry";
const NAME_AT: usize = 0;
const USER_AT: usize = 108;
const SIZE_AT: usize = 124;
const TIME_AT: usize = 136;
const CHECKSUM_AT: usize = 148;
const TYPE_AT: usize = 156;
const LINK_AT: usize = 157;
const MARK_AT: usize = 257;
const USER_NAME_AT: usize = 265;
const GROUP_NAME_AT: usize = 297;
const PREFIX_AT: usize = 345;
const UNSET_BYTE_OF_STAR_AT: usize = 289;
const USER_NAME_OF_STAR_AT: usize = 314;
const GROUP_NAME_OF_STAR_AT: usize = 330;
const LONG_NAMES: &[u8] = b"././@LongLink";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    None,
    Gnu,
    Posix,
    PosixWithoutVersion,
    Star,
}

const MARKS: [Mark; 5] = [
    Mark::None,
    Mark::Gnu,
    Mark::Posix,
    Mark::PosixWithoutVersion,
    Mark::Star,
];

#[derive(Clone)]
struct Header(Vec<u8>);

impl Header {
    fn new(mark: Mark, type_flag: u8) -> Self {
        let header = Self(vec![0; BLOCK])
            .with(NAME_AT, NAME)
            .with(100, b"0000644")
            .with(USER_AT, b"0001750")
            .with(116, b"0001750")
            .with(TIME_AT, b"14400000000")
            .with(TYPE_AT, &[type_flag])
            .sized(0);
        match mark {
            Mark::None => header,
            Mark::Gnu => header.with(MARK_AT, b"ustar  \0").with(USER_NAME_AT, b"u"),
            Mark::Posix => header
                .with(MARK_AT, b"ustar\x0000")
                .with(USER_NAME_AT, b"u")
                .with(GROUP_NAME_AT, b"g")
                .with(329, b"0000000\x000000000"),
            Mark::PosixWithoutVersion => header.with(MARK_AT, b"ustar\0\0\0"),
            Mark::Star => header
                .with(MARK_AT, b"1     3 \0      40000           0H")
                .with(290, b"15313344406 15313344406 ")
                .with(USER_NAME_OF_STAR_AT, b"u")
                .with(508, b"tar\0"),
        }
    }

    fn with(mut self, at: usize, bytes: &[u8]) -> Self {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        self
    }

    fn named(mut self, name: &[u8]) -> Self {
        self.0[..100].fill(0);
        self.with(NAME_AT, name)
    }

    fn sized(self, size: usize) -> Self {
        self.with(SIZE_AT, format!("{size:011o}\0").as_bytes())
    }

    fn summed(self, written: impl Fn(u32) -> String) -> Vec<u8> {
        let blank = self.with(CHECKSUM_AT, &[b' '; 8]);
        let sum = blank.0.iter().map(|byte| u32::from(*byte)).sum();
        blank.with(CHECKSUM_AT, written(sum).as_bytes()).0
    }

    fn before(self, data: &[u8]) -> Vec<u8> {
        let mut entry = self.summed(|sum| format!("{sum:06o}\0 "));
        entry.extend_from_slice(data);
        entry.resize(entry.len().next_multiple_of(BLOCK), 0);
        entry
    }

    fn holding(self, data: &[u8]) -> Vec<u8> {
        self.sized(data.len()).before(data)
    }
}

fn text(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("{name}, line {line}\n").into_bytes())
        .take(length)
        .collect()
}

fn record(key: &str, value: &[u8]) -> Vec<u8> {
    let rest = [b" ", key.as_bytes(), b"=", value, b"\n"].concat();
    let length = (rest.len()..rest.len() + 10)
        .find(|length| length.to_string().len() + rest.len() == *length)
        .unwrap();
    [length.to_string().as_bytes(), &rest].concat()
}

fn records(type_flag: u8, records: &[Vec<u8>]) -> Vec<u8> {
    Header::new(Mark::Posix, type_flag).holding(&records.concat())
}

fn long(type_flag: u8, name: &[u8]) -> Vec<u8> {
    Header::new(Mark::Gnu, type_flag)
        .named(LONG_NAMES)
        .holding(name)
}

fn file(size: usize) -> Vec<u8> {
    Header::new(Mark::Posix, b'0').holding(&text("file", size))
}

fn is_named(archive: &[u8]) -> bool {
    let mut objects = EveryObject::default();
    let report = scanned_before(
        &mut objects,
        NotScannedRecords::Kept,
        &TAR_ARCHIVES,
        archive,
        None,
    );
    report.verdict != Verdict::NothingFound
        || !report.limits.is_empty()
        || !report.not_scanned.is_empty()
}

fn is_named_beside_two_files(what: &[u8]) -> bool {
    let is_marked = what[MARK_AT..].starts_with(b"ustar");
    let file = |name: &str, length: usize| {
        let file = Entry::file(name, &text(name, length));
        if is_marked {
            file
        } else {
            file.without_magic()
        }
        .record()
    };
    is_named(
        &[
            &file("first", 90),
            what,
            &file("last", 900),
            &vec![0; 2 * BLOCK],
        ]
        .concat(),
    )
}

#[test]
fn a_type_is_known_only_under_the_marks_ordinary_archives_have_it_under() {
    for mark in MARKS {
        let known: &[u8] = match mark {
            Mark::None => b"\x00125V0L",
            Mark::Gnu => b"\x000123456DLK",
            Mark::Posix => b"\x0001234567LKxXg",
            Mark::PosixWithoutVersion => b"0125L",
            Mark::Star => b"0123456LK",
        };
        for type_flag in 0..=u8::MAX {
            let header = Header::new(mark, type_flag);
            let entry = match type_flag {
                b'L' | b'K' => header.named(LONG_NAMES).holding(b"a long name\0"),
                b'x' | b'X' | b'g' => header.holding(&record("comment", b"words")),
                b'D' => header.holding(b"Yname\0\0"),
                _ => header.before(b""),
            };
            assert_eq!(
                is_named_beside_two_files(&entry),
                !known.contains(&type_flag),
                "{mark:?} {type_flag}"
            );
        }
    }
}

#[test]
fn a_byte_that_belongs_to_no_known_form_is_named_wherever_it_stands() {
    for mark in MARKS {
        let of_a_text = |at: usize, length: usize| at..=at + length;
        let mut texts = vec![of_a_text(NAME_AT, NAME.len())];
        match mark {
            Mark::None => texts.push(of_a_text(PREFIX_AT, 0)),
            Mark::Gnu => {
                texts.extend([of_a_text(USER_NAME_AT, 1), of_a_text(GROUP_NAME_AT, 0)]);
            }
            Mark::Posix => texts.extend([
                of_a_text(USER_NAME_AT, 1),
                of_a_text(GROUP_NAME_AT, 1),
                of_a_text(PREFIX_AT, 0),
            ]),
            Mark::PosixWithoutVersion => {
                texts.extend([
                    of_a_text(USER_NAME_AT, 0),
                    of_a_text(GROUP_NAME_AT, 0),
                    of_a_text(PREFIX_AT, 0),
                ]);
            }
            Mark::Star => texts.extend([
                of_a_text(UNSET_BYTE_OF_STAR_AT, 0),
                of_a_text(USER_NAME_OF_STAR_AT, 1),
                of_a_text(GROUP_NAME_OF_STAR_AT, 0),
                of_a_text(PREFIX_AT, 0),
            ]),
        }
        for at in (0..BLOCK).filter(|at| !(CHECKSUM_AT..TYPE_AT).contains(at)) {
            let entry = Header::new(mark, b'0').with(at, &[1]).before(b"");
            let is_of_a_text = texts.iter().any(|text| text.contains(&at));
            assert_eq!(
                is_named_beside_two_files(&entry),
                !is_of_a_text,
                "{mark:?} {at}"
            );
        }
    }
}

#[test]
fn a_checksum_is_known_as_digits_between_blanks_and_zeros() {
    type Written = fn(u32) -> String;
    let known: [Written; 10] = [
        |sum| format!("{sum:06o}\0 "),
        |sum| format!("{sum:06o} \0"),
        |sum| format!("{sum:07o}\0"),
        |sum| format!("{sum:07o} "),
        |sum| format!("{sum:08o}"),
        |sum| format!(" {sum:06o}\0"),
        |sum| format!(" {sum:06o} "),
        |sum| format!("{sum:7o}\0"),
        |sum| format!("{sum:06o}\0\0"),
        |sum| format!("{sum:06o}  "),
    ];
    let unknown: [Written; 7] = [
        |sum| format!("+{sum:06o}\0"),
        |sum| format!("\t{sum:06o}\0"),
        |sum| format!("\n{sum:06o}\0"),
        |sum| format!("{sum:06o}\t\0"),
        |sum| format!("{sum:06o}xx"),
        |sum| format!("{sum:06o}\0x"),
        |sum| format!("{sum:06o} x"),
    ];
    let is_named = |written: Written| {
        is_named_beside_two_files(&Header::new(Mark::Posix, b'0').summed(written))
    };
    for written in known {
        assert!(!is_named(written), "{:?}", written(0o12345));
    }
    for written in unknown {
        assert!(is_named(written), "{:?}", written(0o12345));
    }
}

#[test]
fn a_size_is_known_as_digits_between_blanks_and_zeros() {
    let data = text("data", 700);
    let is_named = |written: &str| {
        let header = Header::new(Mark::Posix, b'0').with(SIZE_AT, written.as_bytes());
        is_named_beside_two_files(&header.before(&data))
    };
    let size = data.len();
    for written in [
        format!("{size:011o}\0"),
        format!("{size:011o} "),
        format!("{size:012o}"),
        format!("{size:010o} \0"),
        format!("{size:12o}"),
        format!("{size:11o} "),
        format!("{size:11o}\0"),
    ] {
        assert!(!is_named(&written), "{written:?}");
    }
    for written in [
        format!("\t{size:010o}\0"),
        format!("\n{size:010o}\0"),
        format!("\r{size:010o}\0"),
        format!("\u{c}{size:010o}\0"),
        format!("+{size:010o}\0"),
        format!("\0{size:010o}\0"),
        format!("{size:010o}\0x"),
        format!("{size:010o}\t\0"),
    ] {
        assert!(is_named(&written), "{written:?}");
    }
    let empty = |type_flag: u8, mark: Mark| {
        let header = Header::new(mark, type_flag).with(SIZE_AT, &[0; 12]);
        is_named_beside_two_files(&header.before(b""))
    };
    assert!(!empty(b'V', Mark::None));
    for type_flag in *b"0125D" {
        assert!(empty(type_flag, Mark::Gnu), "{type_flag}");
    }
}

#[test]
fn owners_and_times_are_known_in_base_256_and_as_nothing_but_not_as_blanks() {
    for (at, number, is_known) in [
        (USER_AT, &[0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xfe][..], true),
        (
            USER_AT,
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe],
            true,
        ),
        (USER_AT, &[0x80, 0, 0, 1, 0, 0, 0, 0], false),
        (USER_AT, &[0x81, 0, 0, 0, 0, 0, 0, 1], false),
        (USER_AT, &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1], false),
        (TIME_AT, &[0x80, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0], true),
        (TIME_AT, &[0xff; 12], true),
        (TIME_AT, &[0x80, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0], false),
        (TIME_AT, &[0x80, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0], false),
        (
            TIME_AT,
            &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0],
            false,
        ),
        (USER_AT, b"       \0", true),
        (USER_AT, b"        ", false),
        (TIME_AT, b"           \0", false),
        (329, b"       \0", false),
        (USER_AT, b"     \0\0\0", false),
        (USER_AT, &[0; 8], true),
    ] {
        let header = Header::new(Mark::Gnu, b'0').with(at, number);
        let is_named = is_named_beside_two_files(&header.before(b""));
        assert_eq!(is_named, !is_known, "{at}: {number:?}");
    }
    let size = [&[0x80][..], &[0; 9], &[2, 0]].concat();
    let header = Header::new(Mark::Gnu, b'0').with(SIZE_AT, &size);
    assert!(is_named_beside_two_files(&header.before(&[b'a'; BLOCK])));
}

#[test]
fn what_an_entry_says_is_known_only_where_its_type_says_it() {
    let nameless = |mark: Mark, type_flag: u8| Header::new(mark, type_flag).named(b"");
    let times = b"15313344406 15313344406 ";
    let digest = |type_flag: u8, after_it: u8| {
        Header::new(Mark::Posix, type_flag)
            .with(LINK_AT, b"\0\0\0APK2@\0\x14\0")
            .with(LINK_AT + 11, &[0x8b; 20])
            .with(LINK_AT + 31, &[after_it])
    };
    for (what, header, is_known) in [
        (
            "a nameless folder with a prefix",
            nameless(Mark::Posix, b'5').with(PREFIX_AT, b"folder/"),
            true,
        ),
        (
            "a nameless folder of an old writer",
            nameless(Mark::None, b'5').with(PREFIX_AT, b"folder/"),
            true,
        ),
        (
            "a nameless file with a prefix",
            nameless(Mark::Posix, b'0').with(PREFIX_AT, b"file"),
            false,
        ),
        ("a nameless folder", nameless(Mark::Posix, b'5'), false),
        (
            "a prefix before two times",
            Header::new(Mark::Posix, b'0')
                .with(PREFIX_AT, b"folder")
                .with(476, times),
            true,
        ),
        (
            "a prefix before two times and a mark",
            Header::new(Mark::Posix, b'0')
                .with(PREFIX_AT, b"folder")
                .with(476, times)
                .with(508, b"tar\0"),
            true,
        ),
        (
            "another mark behind two times",
            Header::new(Mark::Posix, b'0')
                .with(476, times)
                .with(508, b"tap\0"),
            false,
        ),
        (
            "a prefix of full length",
            Header::new(Mark::Posix, b'0').with(PREFIX_AT, &[b'p'; 155]),
            true,
        ),
        (
            "two times of GNU",
            Header::new(Mark::Gnu, b'0').with(PREFIX_AT, b"15313344406\x0015313344406\0"),
            true,
        ),
        (
            "a sparse map in a file that is none",
            Header::new(Mark::Gnu, b'0').with(386, b"00000000000\x0000000001000\0"),
            false,
        ),
        (
            "a link name in a hard link",
            Header::new(Mark::Gnu, b'1').with(LINK_AT, b"first"),
            true,
        ),
        (
            "a link name in a file",
            Header::new(Mark::Gnu, b'0').with(LINK_AT, b"first"),
            false,
        ),
        ("a digest of apk-tools", digest(b'0', b'\0'), true),
        (
            "a digest of apk-tools in a link",
            digest(b'2', b'\0'),
            false,
        ),
        ("a digest of apk-tools and more", digest(b'0', b'x'), false),
        (
            "a digest of another form",
            Header::new(Mark::Posix, b'0').with(LINK_AT, b"\0\0\0APK2A\0\x14\0"),
            false,
        ),
        (
            "a file named as a folder",
            Header::new(Mark::Posix, b'0').named(b"folder/"),
            true,
        ),
    ] {
        assert_eq!(
            is_named_beside_two_files(&header.before(b"")),
            !is_known,
            "{what}"
        );
    }
}

#[test]
fn an_entry_without_data_is_known_with_a_size_only_as_old_writers_give_it() {
    let sized = |mark: Mark, type_flag: u8| Header::new(mark, type_flag).sized(4096);
    for (what, header, is_known) in [
        ("a sized folder", sized(Mark::Posix, b'5'), true),
        ("a sized folder of GNU", sized(Mark::Gnu, b'5'), false),
        ("a sized hard link", sized(Mark::Posix, b'1'), true),
        ("an old sized hard link", sized(Mark::None, b'1'), true),
        ("a sized hard link of GNU", sized(Mark::Gnu, b'1'), false),
        ("a sized link", sized(Mark::Posix, b'2'), false),
        ("a sized device", sized(Mark::Posix, b'3'), false),
        ("a sized pipe", sized(Mark::Posix, b'6'), false),
        ("a sized label", sized(Mark::None, b'V'), false),
    ] {
        let entry = header.before(b"");
        assert_eq!(is_named_beside_two_files(&entry), !is_known, "{what}");
    }
    let link_with_data = Header::new(Mark::Posix, b'1').holding(&text("data", BLOCK));
    assert!(is_named_beside_two_files(&link_with_data));
    let folder_with_data = Header::new(Mark::Posix, b'0')
        .named(b"folder/")
        .holding(&text("data", BLOCK));
    assert!(is_named_beside_two_files(&folder_with_data));
}

#[test]
fn what_stands_before_a_file_is_known_in_the_orders_writers_use() {
    let path = || records(b'x', &[record("path", b"a folder/of a file")]);
    let for_all = || records(b'g', &[record("comment", b"words")]);
    let name = || long(b'L', b"a long name\0");
    let link = || long(b'K', b"a long link\0");
    let of_sun = || records(b'X', &[record("mtime", b"5.5")]);
    let as_a_folder = Header::new(Mark::Posix, b'0').named(b"cut at/");
    for (what, before, is_known) in [
        ("records", vec![path()], true),
        ("records of Sun", vec![of_sun()], true),
        ("records for all", vec![for_all()], true),
        (
            "records for all, then records",
            vec![for_all(), path()],
            true,
        ),
        ("a long name", vec![name()], true),
        ("a long link", vec![link()], true),
        ("a long link and name", vec![link(), name()], true),
        ("a long name and link", vec![name(), link()], true),
        ("a long name and records", vec![name(), path()], true),
        ("two records", vec![path(), path()], false),
        ("two long names", vec![name(), name()], false),
        ("two long links", vec![link(), link()], false),
        ("records and a long name", vec![path(), name()], false),
        ("records and a long link", vec![path(), link()], false),
        (
            "records, then records for all",
            vec![path(), for_all()],
            false,
        ),
        (
            "a long name, then records for all",
            vec![name(), for_all()],
            false,
        ),
    ] {
        let entry = [before.concat(), file(700)].concat();
        assert_eq!(is_named_beside_two_files(&entry), !is_known, "{what}");
        let at_the_end = [
            file(700),
            before.concat(),
            vec![0; 2 * BLOCK],
            Entry::file("old", b"").header(),
        ];
        assert_eq!(
            is_named(&at_the_end.concat()),
            !is_known || what != "records for all",
            "{what} at the end"
        );
    }
    let data = text("data", 700);
    for (what, before, is_known) in [
        ("a long name", name(), true),
        ("a path", path(), true),
        ("records of Sun", of_sun(), false),
        (
            "a long name of a folder and a path of a file",
            [long(b'L', b"a folder/\0"), path()].concat(),
            false,
        ),
        (
            "a long name of a file and a path of a folder",
            [name(), records(b'x', &[record("path", b"a folder/")])].concat(),
            false,
        ),
        (
            "a long name and a path only some readers take",
            [name(), records(b'X', &[record("path", b"a file")])].concat(),
            true,
        ),
        (
            "a path only some readers take",
            records(b'X', &[record("path", b"a file")]),
            false,
        ),
        ("a long name of a folder", long(b'L', b"a folder/\0"), false),
        (
            "a path of a folder",
            records(b'x', &[record("path", b"a folder/")]),
            false,
        ),
    ] {
        let entry = [before, as_a_folder.clone().holding(&data)].concat();
        assert_eq!(is_named_beside_two_files(&entry), !is_known, "{what}");
    }
}

#[test]
fn a_file_of_type_zero_named_as_a_folder_is_named_whatever_stands_before_it() {
    let folder = |type_flag: u8, data: &[u8]| {
        Header::new(Mark::Posix, type_flag)
            .named(b"cut at/")
            .holding(data)
    };
    for before in [
        long(b'L', b"a long name\0"),
        records(b'x', &[record("path", b"a file")]),
    ] {
        let named = |of: Vec<u8>| is_named_beside_two_files(&[before.clone(), of].concat());
        assert!(named(folder(0, b"data")));
        assert!(!named(folder(b'0', b"data")));
        assert!(!named(folder(0, b"")));
    }
}

#[test]
fn a_long_name_is_known_as_text_and_at_most_one_zero() {
    for (name, is_known) in [
        (&b"a name\0"[..], true),
        (b"a name", true),
        (b"a name\0\0", false),
        (b"a name\0b", false),
        (b"a\nname\0", false),
        (b"\0", false),
        (&[&b"folder/".repeat(585)[..4094], b"\0"].concat(), true),
        (&[&b"names/of".repeat(512)[..4095], b"\0"].concat(), true),
        (&[&b"names/of".repeat(513)[..4097], b"\0"].concat(), false),
        (&[&b"folder/".repeat(586)[..4097], b"\0"].concat(), false),
    ] {
        for type_flag in *b"LK" {
            let entry = [long(type_flag, name), file(700)].concat();
            assert_eq!(is_named_beside_two_files(&entry), !is_known, "{name:?}");
        }
    }
    let mut padded = long(b'L', b"a name\0");
    padded[BLOCK + 100] = b'x';
    assert!(is_named_beside_two_files(&[padded, file(700)].concat()));
    let under_another_name = Header::new(Mark::Gnu, b'L').holding(b"a name\0");
    let entry = [under_another_name, file(700)].concat();
    assert!(!is_named_beside_two_files(&entry));
    for type_flag in *b"LK" {
        let under_a_folders = Header::new(Mark::Gnu, type_flag)
            .named(b"folder/")
            .holding(b"a name\0");
        let entry = [under_a_folders, file(700)].concat();
        assert!(is_named_beside_two_files(&entry));
    }
    let under_no_name = Header::new(Mark::Gnu, b'L').named(b"").holding(b"a name\0");
    let entry = [under_no_name, file(700)].concat();
    assert!(is_named_beside_two_files(&entry));
}

#[test]
fn records_are_known_by_their_length_key_and_value() {
    let one = |key: &str, value: &[u8]| record(key, value);
    let beside = |type_flag: u8, bytes: &[u8]| {
        let before = Header::new(Mark::Posix, type_flag).holding(bytes);
        is_named_beside_two_files(&[before, file(700)].concat())
    };
    for (bytes, is_known) in [
        (one("path", b"a name"), true),
        (one("size", b"700"), true),
        (one("mtime", b"1.5"), true),
        (one("SCHILY.xattr.user.v", b"any\0bytes\nat all"), true),
        (one("LIBARCHIVE.xattr.user.v", b"QUJD"), true),
        ([one("path", b"a name"), one("size", b"700")].concat(), true),
        (one("path", b""), false),
        (one("path", b"two\nlines"), false),
        (one("path", b"a\0name"), false),
        ([one("path", b"a"), one("path", b"b")].concat(), false),
        (b"11 path=ab\n".to_vec(), true),
        (b"011 path=a\n".to_vec(), false),
        (one("size", b"100"), false),
        (one("size", b"+700"), false),
        (one("size", b" 700"), false),
        (one("size", b"0700"), false),
        (one("size", b"700 "), false),
        (one("size", b""), false),
        ([one("size", b"700"), one("size", b"700")].concat(), false),
        (one("mtime", b"1\n2"), false),
        (one("comment", b"two\nlines"), true),
        (one("RHT.security.selinux", b"a:b:c\0"), true),
        (one("MSWINDOWS.xattr.KERNEL.A", b"\0\n"), true),
        (one("APK-TOOLS.checksum.SHA1", b"0123"), true),
        (one("ANY_VENDOR2.key", b"a value\0\n"), true),
        (one("VENDOR.", b"value"), false),
        (one("VENDOR", b"value"), false),
        (one("Vendor.key", b"value"), false),
        (one("2VENDOR.key", b"value"), false),
        (one("GNU.unheard.of", b"value"), false),
        (one("SCHILY.unheard.of", b"value"), false),
        (one("LIBARCHIVE.unheard.of", b"value"), false),
        (one("GOLANG.unheard.of", b"value"), false),
        (one("MSWINDOWS.unheard.of", b"value"), false),
        (one("RHT.unheard.of", b"value"), false),
        (one("SUN.unheard.of", b"value"), false),
        (one("unheard.of", b"value"), false),
        (vec![], false),
        (one("Path", b"a name"), false),
        (b"013 path=name\n".to_vec(), false),
        (b" 13 path=name\n".to_vec(), false),
        (b"13  path=name\n".to_vec(), false),
        (b"13 path=name ".to_vec(), false),
        (b"14 path=name\n".to_vec(), false),
        (b"9 path=name\n".to_vec(), false),
        (b"10 pathnam\n".to_vec(), false),
        ([one("path", b"name"), b"\0".to_vec()].concat(), false),
    ] {
        let what = String::from_utf8_lossy(&bytes).into_owned();
        assert_eq!(beside(b'x', &bytes), !is_known, "{what:?}");
    }
    assert!(!beside(b'g', &one("comment", b"words")));
    assert!(!beside(b'g', &one("mtime", b"5")));
    for key in ["path", "linkpath", "size", "GNU.sparse.size", "unheard.of"] {
        assert!(beside(b'g', &one(key, b"700")), "{key}");
    }
    let mut padded = records(b'x', &[one("mtime", b"5")]);
    padded[BLOCK + 100] = b'x';
    assert!(is_named_beside_two_files(&[padded, file(700)].concat()));
}

#[test]
fn an_unknown_header_within_what_a_sized_link_may_hold_is_named() {
    let hidden = |header: Vec<u8>| {
        let within = [header, file(BLOCK)].concat();
        let holder =
            Header::new(Mark::Posix, b'0').holding(&[text("junk", BLOCK), within].concat());
        let link = Header::new(Mark::Posix, b'1').sized(2 * BLOCK).before(b"");
        is_named_beside_two_files(&[link, holder].concat())
    };
    assert!(!hidden(Header::new(Mark::Posix, b'0').before(b"")));
    let mut unknown = vec![];
    for (at, byte) in [(105, 1), (300, 1), (400, 1)] {
        unknown.push(Header::new(Mark::PosixWithoutVersion, b'0').with(at, &[byte]));
    }
    unknown.push(Header::new(Mark::Gnu, b'0').with(SIZE_AT, &[0x80, 0]));
    for header in unknown {
        assert!(hidden(header.before(b"")));
    }
}

#[test]
fn what_follows_a_link_with_a_size_is_named_unless_it_is_a_header_or_nothing() {
    let link = || Header::new(Mark::Posix, b'1').sized(2 * BLOCK).before(b"");
    let nameless_folder = Header::new(Mark::Posix, b'5')
        .named(b"")
        .with(PREFIX_AT, b"folder/")
        .before(b"");
    assert!(!is_named_beside_two_files(&link()));
    assert!(!is_named_beside_two_files(
        &[link(), nameless_folder].concat()
    ));
    assert!(is_named_beside_two_files(
        &[link(), text("words", 2 * BLOCK)].concat()
    ));
}

#[test]
fn a_long_name_or_records_that_nothing_follows_are_named() {
    for before in [
        long(b'L', b"a long name\0"),
        records(b'x', &[record("path", b"a file")]),
    ] {
        for end in [0, 2 * BLOCK] {
            let archive = [file(700), before.clone(), vec![0; end]].concat();
            assert!(is_named(&archive));
        }
    }
}

#[test]
fn an_archive_after_the_end_is_named_when_its_first_header_is_unknown() {
    let end = vec![0; 2 * BLOCK];
    let joined = |first: Header| [file(700), end.clone(), first.before(b""), end.clone()].concat();
    for mark in [Mark::None, Mark::Gnu, Mark::Posix] {
        assert!(!is_named(&joined(Header::new(mark, b'0'))));
        assert!(is_named(&joined(
            Header::new(mark, b'0').with(LINK_AT, b"first")
        )));
    }
    let summed_as_signed = Header::new(Mark::Posix, b'0')
        .named(b"\xc3\xa9")
        .summed(|sum| format!("{:06o}\0 ", sum - 2 * 256));
    assert!(is_named(
        &[file(700), end.clone(), summed_as_signed, end].concat()
    ));
}

#[test]
fn archives_joined_after_the_end_name_nothing_whatever_their_first_name_begins_with() {
    let end = vec![0; 2 * BLOCK];
    for name in ["$RECYCLE", "[id].js", "#notes", "{a}", "MZ", "070701", "PK"] {
        for mark in [Mark::Posix, Mark::Gnu, Mark::None] {
            let second = Header::new(mark, b'0').named(name.as_bytes());
            let archive = [file(700), end.clone(), second.holding(b"data"), end.clone()].concat();
            assert!(!is_named(&archive), "{name} {mark:?}");
        }
    }
}

#[test]
fn a_list_of_a_folder_is_known_by_its_items() {
    let long_item = [b"Y".as_slice(), &b"n".repeat(300_000), b"\0\0"].concat();
    for (what, list, is_known) in [
        ("nothing", vec![], true),
        ("no item", b"\0".to_vec(), true),
        ("each item", b"Ya\0Nb\0Dc\0Rd\0Te\0Xf\0\0".to_vec(), true),
        ("an item without a name", b"T\0\0".to_vec(), true),
        ("no zero at its end", b"Ya\0".to_vec(), true),
        ("a long item", long_item, true),
        ("an item cut short", b"Ya\0Nb".to_vec(), false),
        ("an item of another letter", b"Ya\0Zb\0\0".to_vec(), false),
        ("bytes after its end", b"Ya\0\0Nb\0\0".to_vec(), false),
        ("a file", Entry::file("Yes", b"").header(), false),
    ] {
        let entry = Header::new(Mark::Gnu, b'D')
            .named(b"folder/")
            .holding(&list);
        assert_eq!(is_named_beside_two_files(&entry), !is_known, "{what}");
    }
    let list_with = |type_flag: u8, numbers: [&[u8]; 5]| {
        let mut list = vec![b'n'; BLOCK];
        list[0] = b'Y';
        list[TYPE_AT] = type_flag;
        for (at, number) in [100, 108, 116, SIZE_AT, TIME_AT].into_iter().zip(numbers) {
            list[at..at + number.len()].copy_from_slice(number);
        }
        let list = [b"Ya\0".repeat(BLOCK / 3).as_slice(), b"Y\0", &list, b"\0\0"].concat();
        let entry = Header::new(Mark::Gnu, b'D')
            .named(b"folder/")
            .holding(&list);
        is_named_beside_two_files(&entry)
    };
    let numbered = (1..=100u8)
        .flat_map(|name| format!("Y{name}\0").into_bytes())
        .chain([0])
        .collect::<Vec<u8>>();
    for shifted in 0..4 {
        let list = [b"Ya".as_slice(), &b"a".repeat(shifted), b"\0", &numbered].concat();
        let entry = Header::new(Mark::Gnu, b'D').holding(&list);
        assert!(!is_named_beside_two_files(&entry), "{shifted}");
    }
    let owner: &[u8] = b" 001750 ";
    let time: &[u8] = b"14400000000 ";
    let size: &[u8] = b"        104 ";
    assert!(list_with(b'0', [owner, owner, owner, size, time]));
    assert!(list_with(
        b'0',
        [owner, &[0x80; 8], owner, &[0x80; 12], time]
    ));
    assert!(!list_with(
        b'0',
        [owner, owner, owner, b"00000000000 ", time]
    ));
    assert!(!list_with(b'0', [owner, b"17\0Y18\0Y", owner, size, time]));
    assert!(!list_with(b'0', [owner, b"0017x0  ", owner, size, time]));
    assert!(!list_with(
        b'0',
        [owner, owner, owner, size, b"14400000009 "]
    ));
    let nothing: &[u8] = b"00000000000 ";
    assert!(list_with(b'S', [owner, owner, owner, nothing, time]));
    let mut padded = Header::new(Mark::Gnu, b'D').holding(b"Ya\0\0");
    padded[BLOCK + 100] = b'x';
    assert!(is_named_beside_two_files(&padded));
    for of_type in *b"DS" {
        let entry = Header::new(Mark::Gnu, of_type).holding(b"Ya\0\0");
        let sized = records(b'x', &[record("size", b"4")]);
        assert!(is_named_beside_two_files(&[sized, entry].concat()));
    }
}
