#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;

use std::path::Path;

use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use autoit_script::{
    BEFORE_THE_SCRIPT, EQUALS, Member, PLAIN_SCRIPT, Symbol, TOKENISED_SCRIPT, Token, Version,
    Written, autoit_archive, packed_as, quoted, script, symbols_of, variable,
};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:4d5a:MS-EXE:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:a3484bbe986c4aa9994c530a86d6487d41553321454130(35|36):AutoIt:CL_TYPE_ANY:CL_TYPE_AUTOIT
";
const BODIES: &str = "Test.Late:0:*:4c4154454d41524b\nTest.Smile:0:*:f09f9880\n";
const DAMAGED: &str = "damaged-structure";

struct Bench {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

impl Bench {
    fn new(test: &str) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)] {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "loose").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn members_of(&self, contents: &[u8]) -> Vec<String> {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let directory: &Path = &self.directory;
        let found =
            comparison_report_objects(&self.compiled.image, &["--every-match"], &input, directory)
                .unwrap();
        found
            .iter()
            .filter(|object| object["parent"] == found[0]["id"])
            .map(|object| object["sha256"].as_str().unwrap().to_owned())
            .collect()
    }

    fn times_opened(&self, contents: &[u8], member: &[u8]) -> usize {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let directory: &Path = &self.directory;
        let options = ["--every-match", "--unproved-extra-content"];
        comparison_report_objects(&self.compiled.image, &options, &input, directory)
            .unwrap()
            .iter()
            .filter(|object| object["sha256"].as_str().unwrap() == sha256(member))
            .count()
    }

    fn native(&self, contents: &[u8], settings: &[&str]) -> (String, String) {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let all = [&["--matching.every-match=true"], settings].concat();
        let record = native_scan(&self.compiled.image, &all, &input).unwrap();
        let verdict = record["verdict"].as_str().unwrap().to_owned();
        (verdict, record.to_string())
    }

    fn limits_of_the_report(&self, contents: &[u8]) -> Vec<String> {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let directory: &Path = &self.directory;
        comparison_report_objects(&self.compiled.image, &["--every-match"], &input, directory)
            .unwrap()
            .iter()
            .map(|object| object["limits"].to_string())
            .take(1)
            .collect()
    }

    fn assert_named(&self, contents: &[u8], settings: &[&str], what: &str, case: &str) {
        let (verdict, record) = self.native(contents, settings);
        assert_eq!(verdict, "incomplete", "{case}: {record}");
        assert!(
            record.contains(&format!("\"{what}\"")),
            "{case}: {what} in {record}"
        );
    }
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn words(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|word| format!("word {word}, ").into_bytes())
        .collect()
}

fn plain_script(version: Version) -> Member {
    Member::packed(version, PLAIN_SCRIPT, b"MsgBox(0, \"a\", \"b\")\r\n")
}

fn tokenised(tokens: &[u8]) -> Vec<u8> {
    let member = Member::packed(Version::Ea06, TOKENISED_SCRIPT, tokens);
    autoit_archive(Version::Ea06, &[member]).bytes
}

#[test]
fn a_packed_member_unpacks_to_the_bytes_its_symbols_stand_for() {
    let bench = Bench::new("autoit-unpacking");
    let run = |distance, length| Symbol::Match { distance, length };
    let literals = |bytes: &[u8]| {
        bytes
            .iter()
            .copied()
            .map(Symbol::Literal)
            .collect::<Vec<_>>()
    };
    let sixteen = b"sixteen letters.";
    for version in Version::ALL {
        let cut_at_a_symbol = match version {
            Version::Ea05 => [sixteen.as_slice(), b"\0"].concat(),
            Version::Ea06 => sixteen.to_vec(),
        };
        for (case, declared, symbols, unpacked) in [
            (
                "a run of every length field",
                2_001,
                [literals(b"a"), vec![run(1, 2_000)]].concat(),
                vec![b'a'; 2_001],
            ),
            (
                "a copy from exactly its start",
                9,
                [literals(b"abc"), vec![run(3, 6)]].concat(),
                b"abcabcabc".to_vec(),
            ),
            (
                "a copy from before its start",
                13,
                [literals(b"abcdefgh"), vec![run(9, 5)]].concat(),
                b"abcdefgh".to_vec(),
            ),
            (
                "a copy past its declared size",
                13,
                [literals(b"abcdefgh"), vec![run(4, 6)]].concat(),
                b"abcdefgh".to_vec(),
            ),
            (
                "data that ends between two symbols",
                40,
                literals(sixteen),
                cut_at_a_symbol,
            ),
        ] {
            let stored = packed_as(version, declared, &symbols);
            let member = Member::holding("FILE", 1, stored, declared);
            let archive = autoit_archive(version, &[plain_script(version), member]).bytes;
            assert_eq!(
                bench.members_of(&archive).get(1),
                Some(&sha256(&unpacked)),
                "{version:?} {case}"
            );
        }
    }
}

#[test]
fn tokens_are_written_as_the_reference_scanner_writes_them() {
    let bench = Bench::new("autoit-tokens");
    let text = |token, text: &str| Token::Text(token, text.to_owned());
    let long = "x".repeat(300);
    let quoted_long = format!("\"{long}\" \n");
    for (case, tokens, written) in [
        (
            "a small long",
            vec![Token::Long(1 << 40)],
            b"0x0000010000000000 \n".as_slice(),
        ),
        (
            "a long whose low half is negative",
            vec![Token::Long(0x8000_0000)],
            b"0xffffffff80000000 \n",
        ),
        (
            "a negative not-a-number",
            vec![Token::Double(-f64::NAN)],
            b"-nan \n",
        ),
        (
            "the least plain fraction",
            vec![Token::Double(0.0001)],
            b"0.0001 \n",
        ),
        (
            "a smaller fraction",
            vec![Token::Double(0.000_01)],
            b"1e-05 \n",
        ),
        (
            "the largest plain number",
            vec![Token::Double(123_456.0)],
            b"123456 \n",
        ),
        (
            "a larger number",
            vec![Token::Double(1_234_567.0)],
            b"1.23457e+06 \n",
        ),
        (
            "a user's function",
            vec![text(0x34, "Mine"), Token::Operator(0x47)],
            b"Mine( \n",
        ),
        ("a long string", vec![quoted(&long)], quoted_long.as_bytes()),
        (
            "five Latin characters of ten",
            vec![quoted("abcde\u{430}\u{431}\u{432}\u{433}\u{434}")],
            b"\"abcde\x30\x31\x32\x33\x34\" \n",
        ),
        (
            "a mark and one character",
            vec![quoted("\u{feff}x")],
            b"\"\xffx\" \n",
        ),
        (
            "a mark and three characters",
            vec![quoted("\u{feff}abc")],
            b"\"abc\0\" \n",
        ),
    ] {
        assert_eq!(
            bench.members_of(&tokenised(&script(&[tokens]))),
            [sha256(written)],
            "{case}"
        );
    }

    for (case, last) in [
        ("a keyword", Token::Keyword(1)),
        ("a string", quoted("words")),
    ] {
        let mut without_its_line_end = script(&[vec![variable("NAME"), EQUALS, last]]);
        without_its_line_end.pop();
        assert_eq!(
            bench.members_of(&tokenised(&without_its_line_end)),
            [sha256(b"$NAME = ")],
            "{case} that ends the script"
        );
    }

    let tokens = script(&[vec![variable("NAME"), EQUALS, quoted("words")]]);
    let in_the_older_format = Member::packed(Version::Ea05, TOKENISED_SCRIPT, &tokens);
    assert_eq!(
        bench.members_of(&autoit_archive(Version::Ea05, &[in_the_older_format]).bytes),
        [sha256(&tokens)]
    );

    for text in ["a \u{1f600} b", "\u{feff}abc \u{1f600} b"] {
        let (_, record) = bench.native(&tokenised(&script(&[vec![quoted(text)]])), &[]);
        assert!(record.contains("Test.Smile.UNOFFICIAL"), "{record}");
    }
}

fn after_an_empty_member_a_byte_short(version: Version, late: &[u8]) -> Vec<u8> {
    let empty = Member::stored("FILE", b"");
    let mut written = autoit_archive(
        version,
        &[plain_script(version), empty, Member::stored("FILE", late)],
    );
    written.bytes.remove(written.data[1].start - 1);
    written.bytes
}

fn within_a_marker_member(version: Version, late: &[u8]) -> Vec<u8> {
    let marker = Member::stored(BEFORE_THE_SCRIPT, b"no command line");
    let mut written = autoit_archive(
        version,
        &[marker, Member::stored("FILE", late), plain_script(version)],
    );
    let key = match version {
        Version::Ea05 => 0x45aa,
        Version::Ea06 => 0x87bc,
    };
    let size = u32::try_from(written.members[1].end - written.data[0].start).unwrap() ^ key;
    let size_at = written.data[0].start - 28;
    written.bytes[size_at..size_at + 4].copy_from_slice(&size.to_le_bytes());
    written.bytes
}

fn script_and_two_files(version: Version, late: &[u8]) -> Written {
    let small = Member::stored("FILE", b"a small file");
    autoit_archive(
        version,
        &[plain_script(version), small, Member::stored("FILE", late)],
    )
}

#[test]
fn a_member_the_walk_cannot_reach_is_named() {
    let bench = Bench::new("autoit-unreached");
    let late = [words(10), b"LATEMARK".to_vec()].concat();
    for version in Version::ALL {
        let written = script_and_two_files(version, &late);
        let whole = written.bytes;
        assert!(bench.native(&whole, &[]).1.contains("Test.Late"));
        let last_starts_at = written.members[2].start;
        let changed = |at: usize, value: u8| {
            let mut bytes = whole.clone();
            bytes[at] = value;
            bytes
        };
        let with_a_byte_more = |at: usize| [&whole[..at], b"\0", &whole[at..]].concat();
        let name_holding_a_member = {
            let mut bytes = whole.clone();
            let swallowed = last_starts_at - written.members[1].start;
            let length_at = written.members[1].start + 4;
            let key = match version {
                Version::Ea05 => 0x29bc,
                Version::Ea06 => 0xadbc,
            };
            let units = match version {
                Version::Ea05 => swallowed,
                Version::Ea06 => swallowed / 2,
            };
            let length = u32::try_from(units).unwrap() ^ key;
            bytes[length_at..length_at + 4].copy_from_slice(&length.to_le_bytes());
            bytes
        };
        let stored_size_at = written.data[1].start - 28;
        let no_stored_size = match version {
            Version::Ea05 => 0xaa,
            Version::Ea06 => 0xbc,
        };
        let another_version = match version {
            Version::Ea05 => b'6',
            Version::Ea06 => b'5',
        };
        for (case, file) in [
            (
                "a byte between two members",
                with_a_byte_more(last_starts_at),
            ),
            (
                "a stored size of nothing",
                changed(stored_size_at, no_stored_size),
            ),
            ("the other version", changed(23, another_version)),
            (
                "a kind that takes in the next member",
                name_holding_a_member,
            ),
            (
                "a byte less in the digest",
                [&whole[..30], &whole[31..]].concat(),
            ),
            (
                "a byte less in the digest of a script alone",
                [&whole[..30], &whole[31..written.members[0].end]].concat(),
            ),
            (
                "no digest",
                [&whole[..24], &whole[40..written.members[0].end]].concat(),
            ),
            (
                "a mark of no known version before it",
                [
                    &whole[..last_starts_at],
                    &whole[..23],
                    b"7",
                    &whole[last_starts_at..],
                ]
                .concat(),
            ),
            (
                "an empty member a byte short before it",
                after_an_empty_member_a_byte_short(version, &late),
            ),
            (
                "a marker member whose size takes it in",
                within_a_marker_member(version, &late),
            ),
            (
                "cut within its first eight bytes",
                whole[..last_starts_at + 6].to_vec(),
            ),
        ] {
            bench.assert_named(&file, &[], DAMAGED, &format!("{version:?} {case}"));
        }
    }
}

#[test]
fn a_last_member_the_walk_cannot_reach_is_named() {
    let bench = Bench::new("autoit-unreached-last");
    let late = [words(10), b"LATEMARK".to_vec()].concat();
    for version in Version::ALL {
        let written = script_and_two_files(version, &late);
        let whole = written.bytes;
        let last_starts_at = written.members[2].start;
        let changed = |at: usize, value: u8| {
            let mut bytes = whole.clone();
            bytes[at] = value;
            bytes
        };
        let last_stored_size_at = written.data[2].start - 28;
        let low = whole[last_stored_size_at] ^ u8::try_from(late.len()).unwrap();
        bench.assert_named(
            &changed(last_stored_size_at, low),
            &[],
            DAMAGED,
            &format!("{version:?} the last member's stored size of nothing"),
        );
        let empty = Member::stored("FILE", b"");
        let empty_last = autoit_archive(version, &[plain_script(version), empty]).bytes;
        assert_eq!(
            bench.native(&empty_last, &[]).0,
            "clean",
            "{version:?} empty"
        );
        for bytes in 1..=16 {
            let cut = &empty_last[..empty_last.len() - bytes];
            bench.assert_named(cut, &[], DAMAGED, &format!("{version:?} {bytes} short"));
        }
        let with_a_gap = [&whole[..last_starts_at], &[0; 30], &whole[last_starts_at..]].concat();
        assert_eq!(
            bench.limits_of_the_report(&with_a_gap),
            bench.limits_of_the_report(&whole),
            "{version:?}"
        );
        for gap in 90..140 {
            let file = [
                &whole[..last_starts_at],
                &vec![0; gap],
                &whole[last_starts_at..],
            ]
            .concat();
            bench.assert_named(
                &file,
                &[],
                DAMAGED,
                &format!("{version:?} after {gap} bytes"),
            );
        }

        for at in last_starts_at..last_starts_at + 4 {
            let one_less = [&whole[..at], &whole[at + 1..]].concat();
            bench.assert_named(
                &one_less,
                &[],
                DAMAGED,
                &format!("{version:?} without {at}"),
            );
            let one_more = [&whole[..at], b"\x55", &whole[at..]].concat();
            bench.assert_named(
                &one_more,
                &[],
                DAMAGED,
                &format!("{version:?} more at {at}"),
            );
        }

        let far = [vec![0; 40_000], whole[last_starts_at..].to_vec()].concat();
        let far_on = [&whole[..last_starts_at], &far].concat();
        bench.assert_named(&far_on, &[], DAMAGED, "a member far after the last");
        let only_a_magic = [
            &whole[..last_starts_at],
            b"\0\0\0",
            &far[40_000..40_004],
            &[0; 90],
        ]
        .concat();
        assert_eq!(bench.native(&only_a_magic, &[]).0, "clean", "{version:?}");
    }
}

#[test]
fn every_archive_a_file_holds_is_opened_once() {
    let bench = Bench::new("autoit-several");
    let late = [words(300), b"LATEMARK".to_vec()].concat();
    for version in Version::ALL {
        let first = autoit_archive(
            version,
            &[plain_script(version), Member::stored("FILE", &words(300))],
        )
        .bytes;
        let last = autoit_archive(
            version,
            &[
                plain_script(version),
                Member::packed(version, "FILE", &late),
            ],
        )
        .bytes;
        let alone = [first.as_slice(), &first, &last].concat();
        let in_a_program = [b"MZ".as_slice(), &[0; 2_000], &alone].concat();
        for file in [alone, in_a_program] {
            let (verdict, record) = bench.native(&file, &[]);
            assert_eq!(verdict, "detected", "{version:?}: {record}");
            assert_eq!(bench.times_opened(&file, &late), 1, "{version:?}");
            assert!(!record.contains(DAMAGED), "{version:?}: {record}");
        }

        let small = |content: &[u8]| {
            autoit_archive(
                version,
                &[plain_script(version), Member::stored("FILE", content)],
            )
            .bytes
        };
        let close_together = [small(b"one file"), small(b"another file"), small(&late)].concat();
        let in_a_program = [b"MZ".as_slice(), &[0; 2_000], &close_together].concat();
        for file in [close_together, in_a_program] {
            for member in [b"one file".as_slice(), b"another file", &late] {
                assert_eq!(bench.times_opened(&file, member), 1, "{version:?}");
            }
        }

        let one_more_at_most = ["--limits.extra-content-objects=1"];
        let several = [small(b"one file"), small(b"another file")].concat();
        bench.assert_named(
            &several,
            &one_more_at_most,
            "extra-content-objects",
            &format!("{version:?}"),
        );

        let broken = Member::stored("FILE", b"one file");
        let mut broken = autoit_archive(version, &[plain_script(version), broken]);
        let kind_length_at = broken.members[1].start + 4;
        broken.bytes[kind_length_at..kind_length_at + 4].fill(0xff);
        let after_a_broken_member = [broken.bytes, last.clone()].concat();
        assert_eq!(
            bench.times_opened(&after_a_broken_member, &late),
            1,
            "{version:?}"
        );

        let two_marks = [&first[..40], &words(200)[..960], b"a line\n", &last].concat();
        assert_eq!(bench.times_opened(&two_marks, &late), 1, "{version:?}");
    }
}

#[test]
fn what_a_member_leaves_over_or_misstates_is_named() {
    let bench = Bench::new("autoit-left-over");
    let content = words(20);
    for version in Version::ALL {
        let of = |member: Member| autoit_archive(version, &[plain_script(version), member]).bytes;
        let packed = packed_as(version, content.len(), &symbols_of(&content));
        let followed_by =
            |more: &[u8]| Member::holding("FILE", 1, [&packed, more].concat(), content.len());
        let from_nowhere = packed_as(
            version,
            content.len() + 9,
            &[
                symbols_of(&content),
                vec![Symbol::Match {
                    distance: 0,
                    length: 9,
                }],
            ]
            .concat(),
        );
        let undeclared = packed_as(version, 0, &symbols_of(&content));
        assert_eq!(bench.native(&of(followed_by(&[0; 6])), &[]).0, "clean");
        let nothing_packed = Member::holding("FILE", 1, packed_as(version, 0, &[]), 0);
        assert_eq!(bench.native(&of(nothing_packed), &[]).0, "clean");
        for (case, member) in [
            ("data after its last symbol", followed_by(b"more")),
            (
                "a copy of nothing it wrote",
                Member::holding("FILE", 1, from_nowhere, content.len() + 9),
            ),
            (
                "nothing declared and its zeros",
                Member::holding(
                    "FILE",
                    1,
                    [packed_as(version, 0, &[]), vec![0; 9]].concat(),
                    0,
                ),
            ),
            (
                "nothing declared in its data alone",
                Member::holding("FILE", 1, packed_as(version, 0, &[]), 9),
            ),
            (
                "no declared size",
                Member::holding("FILE", 1, undeclared, 0),
            ),
            (
                "a marker member that says its packed data is stored",
                Member::holding(BEFORE_THE_SCRIPT, 0, packed.clone(), packed.len()),
            ),
        ] {
            let file = match case {
                "a marker member that says its packed data is stored" => {
                    autoit_archive(version, &[member, plain_script(version)]).bytes
                }
                _ => of(member),
            };
            bench.assert_named(&file, &[], DAMAGED, &format!("{version:?} {case}"));
        }

        let unicode = Member::packed(version, ">AUTOIT UNICODE SCRIPT<", &content);
        assert_eq!(
            bench
                .native(&autoit_archive(version, &[unicode]).bytes, &[])
                .0,
            "clean"
        );
    }

    let mut with_more = script(&[vec![variable("A"), EQUALS, quoted("words")]]);
    with_more.extend_from_slice(b"more");
    bench.assert_named(
        &tokenised(&with_more),
        &[],
        DAMAGED,
        "tokens after its lines",
    );

    let many_words = vec![Token::Function(300); 3_000];
    let grows = tokenised(&script(&[many_words]));
    bench.assert_named(
        &grows,
        &["--limits.file-size=20000B"],
        "file-size",
        "a script longer than the limit once written out",
    );
    let grows_whole = vec![quoted(&"\u{4e00}".repeat(9_000))];
    bench.assert_named(
        &tokenised(&script(&[grows_whole])),
        &["--limits.file-size=20000B"],
        "file-size",
        "a script longer than the limit with its characters whole",
    );
}
