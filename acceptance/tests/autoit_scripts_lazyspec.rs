#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;

use std::io::Write as _;
use std::path::Path;

use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use autoit_script::{
    BEFORE_THE_SCRIPT, EQUALS, Member, PLAIN_SCRIPT, Symbol, TOKENISED_SCRIPT, Token, Version,
    autoit_archive, packed_as, quoted, script, symbols_of, variable,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:4d5a:MS-EXE:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
1:*:a3484bbe986c4aa9994c530a86d6487d41553321454130(35|36):AutoIt:CL_TYPE_ANY:CL_TYPE_AUTOIT
";
const BODIES: &str = "\
Test.First:0:*:46495253544d41524b
Test.Second:0:*:5345434f4e444d41524b
Test.Page:3:*:6d61726b207570
Test.Text:7:*:6d61726b3c623e7570
Test.Whole:0:*:d181d0bbd0bed0b2d0be
";
const TEXT_INSIDE_A_SCRIPT: &str =
    "Test.TextInScript;Engine:51-255,Container:CL_TYPE_AUTOIT,Target:7;0;6d61726b3c623e7570\n";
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
        for (name, contents) in [
            ("types.ftm", FILE_TYPES),
            ("local.ndb", BODIES),
            ("local.ldb", TEXT_INSIDE_A_SCRIPT),
        ] {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "loose").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn compared(&self, contents: &[u8]) -> Vec<Value> {
        self.compared_with(contents, &[])
    }

    fn compared_with(&self, contents: &[u8], options: &[&str]) -> Vec<Value> {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let directory: &Path = &self.directory;
        let options = [&["--every-match"], options].concat();
        comparison_report_objects(&self.compiled.image, &options, &input, directory).unwrap()
    }

    fn native(&self, contents: &[u8], settings: &[&str]) -> Seen {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let mut all = vec!["--matching.every-match=true"];
        all.extend_from_slice(settings);
        let record = native_scan(&self.compiled.image, &all, &input).unwrap();
        Seen {
            verdict: record["verdict"].as_str().unwrap().to_owned(),
            findings: record.to_string(),
        }
    }
}

struct Seen {
    verdict: String,
    findings: String,
}

impl Seen {
    fn names(&self, what: &str) -> bool {
        self.findings.contains(&format!("\"{what}\""))
    }

    fn assert_left(&self, what: &str, of: &str) {
        assert_eq!(self.verdict, "incomplete", "{of}: {}", self.findings);
        assert!(self.names(what), "{of}: {}", self.findings);
    }
}

fn text_holding(body: &str, lines: usize) -> Vec<u8> {
    let mut text: Vec<u8> = (0..lines)
        .flat_map(|line| format!("line {line} of a member, words and words\n").into_bytes())
        .collect();
    text.extend_from_slice(body.as_bytes());
    text
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn children(found: &[Value]) -> Vec<String> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn plain_script(version: Version) -> Member {
    Member::packed(version, PLAIN_SCRIPT, b"MsgBox(0, \"a\", \"b\")\r\n")
}

fn tokenised(lines: &[Vec<Token>]) -> Member {
    Member::packed(Version::Ea06, TOKENISED_SCRIPT, &script(lines))
}

fn cut_by(version: Version, members: &[Member], bytes: usize) -> Vec<u8> {
    let mut archive = autoit_archive(version, members).bytes;
    archive.truncate(archive.len() - bytes);
    archive
}

fn carrying(before: usize, archive: &[u8], after: usize) -> Vec<u8> {
    let mut program = b"MZ".to_vec();
    program.resize(before, 0);
    program.extend_from_slice(archive);
    program.resize(program.len() + after, 0);
    program
}

fn zipped(contents: &[u8]) -> Vec<u8> {
    let crc = {
        let mut crc = flate2::Crc::new();
        crc.update(contents);
        crc.sum()
    };
    let size = u32::try_from(contents.len()).unwrap().to_le_bytes();
    let shared = [
        [20, 0, 0, 0, 0, 0, 0, 0, 0, 0].as_slice(),
        &crc.to_le_bytes(),
        &size,
        &size,
        &[5, 0, 0, 0],
    ]
    .concat();
    let mut zip = Vec::new();
    zip.write_all(b"PK\x03\x04").unwrap();
    zip.extend_from_slice(&shared);
    zip.extend_from_slice(b"a.exe");
    zip.extend_from_slice(contents);
    let directory_at = u32::try_from(zip.len()).unwrap();
    zip.extend_from_slice(b"PK\x01\x02\x14\0");
    zip.extend_from_slice(&shared);
    zip.extend_from_slice(&[0; 14]);
    zip.extend_from_slice(b"a.exe");
    let directory = u32::try_from(zip.len()).unwrap() - directory_at;
    zip.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    zip.extend_from_slice(&directory.to_le_bytes());
    zip.extend_from_slice(&directory_at.to_le_bytes());
    zip.extend_from_slice(&[0, 0]);
    zip
}

#[test]
fn a_compiled_autoit_scripts_members_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str =
        "A Compiled AutoIt Script's Members Are Scanned As Objects Of Their Own";
    let bench = Bench::new("autoit-members");
    let first = text_holding("FIRSTMARK", 9);
    let second = text_holding("SECONDMARK", 700);
    for version in Version::ALL {
        let archive = autoit_archive(
            version,
            &[
                Member::stored("FILE", &first),
                Member::stored("FILE", b""),
                Member::stored("FILE", b"abc"),
                Member::packed(version, "FILE", &second),
                plain_script(version),
            ],
        );

        let found = bench.compared(&archive.bytes);

        assert_eq!(found[0]["type"], "CL_TYPE_AUTOIT", "{REQUIREMENT}");
        assert_eq!(
            children(&found),
            [
                sha256(&first),
                sha256(&second),
                sha256(b"MsgBox(0, \"a\", \"b\")\r\n")
            ],
            "{REQUIREMENT} {version:?}"
        );
        for (hash, name) in [
            (sha256(&first), "Test.First.UNOFFICIAL"),
            (sha256(&second), "Test.Second.UNOFFICIAL"),
        ] {
            let member = found
                .iter()
                .find(|object| object["sha256"] == hash.as_str())
                .unwrap();
            assert_eq!(member["depth"], 1, "{REQUIREMENT} {version:?}");
            assert!(
                detections(member).contains(&name.to_owned()),
                "{REQUIREMENT} {version:?}"
            );
        }
    }
}

#[test]
fn an_ea06_script_is_scanned_as_the_text_its_tokens_stand_for() {
    const REQUIREMENT: &str = "An EA06 Script Is Scanned As The Text Its Tokens Stand For";
    let bench = Bench::new("autoit-tokens");
    let lines = [
        vec![variable("NUMBER"), EQUALS, Token::Integer(42)],
        vec![
            Token::Text(0x32, "CRLF".to_owned()),
            Token::Double(1.5),
            Token::Text(0x35, "NAME".to_owned()),
            quoted("words"),
        ],
    ];
    let text = "$NUMBER = 0x0000002a \n@CRLF 1.5 .NAME \"words\" \n";
    let archive = autoit_archive(Version::Ea06, &[tokenised(&lines)]);

    let found = bench.compared(&archive.bytes);

    assert_eq!(children(&found), [sha256(text.as_bytes())], "{REQUIREMENT}");
    assert_eq!(bench.native(&archive.bytes, &[]).verdict, "clean");

    let lines = [vec![variable("A"), EQUALS, quoted("ещё одно слово")]];
    let archive = autoit_archive(Version::Ea06, &[tokenised(&lines)]);

    let compared = bench.compared(&archive.bytes);
    assert_eq!(children(&compared).len(), 1, "{REQUIREMENT}");
    assert!(
        compared.iter().all(|object| detections(object).is_empty()),
        "{REQUIREMENT}"
    );
    let native = bench.native(&archive.bytes, &[]);
    assert_eq!(native.verdict, "detected", "{REQUIREMENT}");
    assert!(
        native.names("Test.Whole.UNOFFICIAL"),
        "{REQUIREMENT} {}",
        native.findings
    );
}

#[test]
fn a_compiled_autoit_script_a_windows_program_carries_is_opened() {
    const REQUIREMENT: &str = "A Compiled AutoIt Script A Windows Program Carries Is Opened";
    let bench = Bench::new("autoit-programs");
    let first = text_holding("FIRSTMARK", 30);
    for version in Version::ALL {
        let archive = autoit_archive(
            version,
            &[
                plain_script(version),
                Member::packed(version, "FILE", &first),
            ],
        )
        .bytes;
        for (before, after) in [(2_000, 0), (2_000, 600), (70_000, 8)] {
            let program = carrying(before, &archive, after);
            for file in [zipped(&program), program] {
                let found = bench.compared(&file);

                assert!(
                    found
                        .iter()
                        .any(|object| object["sha256"] == sha256(&first).as_str()),
                    "{REQUIREMENT} {version:?} {before} {after}"
                );
                assert!(
                    bench.native(&file, &[]).names("Test.First.UNOFFICIAL"),
                    "{REQUIREMENT} {version:?} {before} {after}"
                );
            }
        }
    }
}

#[test]
fn text_taken_from_a_compiled_autoit_script_stays_text_whatever_a_full_scan_finds_in_it() {
    const REQUIREMENT: &str =
        "Text Taken From A Compiled AutoIt Script Stays Text Whatever A Full Scan Finds In It";
    const PAGE: &str = "<html><body><p>MARK<b>UP</b></p></body></html>";
    let bench = Bench::new("autoit-pages");
    let (late, early) = (text_holding(PAGE, 60), text_holding(PAGE, 2));
    for version in Version::ALL {
        let within = |member: &[u8]| {
            autoit_archive(
                version,
                &[
                    plain_script(version),
                    Member::packed(version, "FILE", member),
                ],
            )
            .bytes
        };
        for (case, file, expected) in [
            (
                "late",
                within(&late),
                ["Test.Text.UNOFFICIAL", "Test.TextInScript.UNOFFICIAL"].as_slice(),
            ),
            ("early", within(&early), &["Test.Page.UNOFFICIAL"]),
            (
                "in a zip in it",
                within(&zipped(&late)),
                &["Test.Page.UNOFFICIAL"],
            ),
            ("in a zip", zipped(&late), &["Test.Page.UNOFFICIAL"]),
        ] {
            let mut found: Vec<String> =
                bench.compared(&file).iter().flat_map(detections).collect();
            found.sort();
            found.dedup();
            assert_eq!(found, expected, "{REQUIREMENT} {version:?} {case}");
        }
    }
}

#[test]
fn members_the_reference_scanner_misses_are_scanned_in_native_mode() {
    const REQUIREMENT: &str = "Members The Reference Scanner Misses Are Scanned In Native Mode";
    let bench = Bench::new("autoit-missed");
    let first = text_holding("FIRSTMARK", 3);
    let member = || Member::stored("FILE", &first);
    let mut missed = Vec::new();
    for version in Version::ALL {
        let whole = autoit_archive(version, &[plain_script(version), member()]).bytes;
        missed.push([b"text before the mark ".as_slice(), &whole].concat());
        let without_the_word = Member::stored("FILE", &text_holding("", 40));
        let before = autoit_archive(version, &[plain_script(version), without_the_word]).bytes;
        missed.push([before.as_slice(), &before, &whole].concat());
        missed.push(
            autoit_archive(
                version,
                &[
                    plain_script(version),
                    Member::holding("FILE", 1, b"abc".to_vec(), 3),
                    member(),
                ],
            )
            .bytes,
        );
    }
    missed.push(
        autoit_archive(
            Version::Ea06,
            &[
                plain_script(Version::Ea06),
                Member::stored("", b"a member with no kind"),
                member(),
            ],
        )
        .bytes,
    );
    for (index, file) in missed.iter().enumerate() {
        let compared = bench.compared(file);
        assert!(
            compared.iter().all(|object| detections(object).is_empty()),
            "{REQUIREMENT} {index}"
        );
        assert!(
            bench.native(file, &[]).names("Test.First.UNOFFICIAL"),
            "{REQUIREMENT} {index}"
        );
        let asked_for = bench.compared_with(file, &["--unproved-extra-content"]);
        assert!(
            asked_for
                .iter()
                .any(|object| !detections(object).is_empty()),
            "{REQUIREMENT} {index}"
        );
    }
}

fn archives_not_read_whole(
    version: Version,
    words: &[u8],
) -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let archive_of =
        |member: Member| autoit_archive(version, &[plain_script(version), member]).bytes;
    let packed = packed_as(version, words.len(), &symbols_of(words));
    let before_the_start = packed_as(
        version,
        400,
        &[
            Symbol::Literal(b'a'),
            Symbol::Match {
                distance: 9,
                length: 5,
            },
        ],
    );
    let mut unknown = packed.clone();
    unknown[3] = b'7';

    vec![
        (
            "cut in its data",
            cut_by(
                version,
                &[plain_script(version), Member::stored("FILE", words)],
                5,
            ),
            DAMAGED,
        ),
        (
            "failing its checksum",
            archive_of(Member::stored("FILE", words).with_checksum(7)),
            DAMAGED,
        ),
        (
            "ending before its declared size",
            archive_of(Member::holding(
                "FILE",
                1,
                packed_as(version, words.len() + 1_000, &symbols_of(words)),
                words.len(),
            )),
            DAMAGED,
        ),
        (
            "copying from before its start",
            archive_of(Member::holding("FILE", 1, before_the_start, 400)),
            DAMAGED,
        ),
        (
            "packed and said to be stored",
            archive_of(Member::holding("FILE", 0, packed.clone(), words.len())),
            DAMAGED,
        ),
        (
            "packed, and said to be stored at one size",
            archive_of(Member::holding("FILE", 0, packed.clone(), packed.len())),
            DAMAGED,
        ),
        (
            "stored in a way no version has",
            archive_of(Member::holding("FILE", 2, words.to_vec(), words.len())),
            DAMAGED,
        ),
        (
            "of an unknown packing",
            archive_of(Member::holding("FILE", 1, unknown, words.len())),
            "undecoded-compression",
        ),
        (
            "without a script",
            autoit_archive(version, &[Member::stored("FILE", words)]).bytes,
            DAMAGED,
        ),
        (
            "ending where a script is due",
            autoit_archive(
                version,
                &[
                    plain_script(version),
                    Member::stored(BEFORE_THE_SCRIPT, words),
                ],
            )
            .bytes,
            DAMAGED,
        ),
    ]
}

fn archives_with_a_member_out_of_reach(
    version: Version,
    words: &[u8],
) -> [(&'static str, Vec<u8>); 3] {
    let written = autoit_archive(
        version,
        &[plain_script(version), Member::stored("FILE", words)],
    );
    let (before, last) = written.bytes.split_at(written.members[1].start);
    let of_the_other_version = Version::ALL
        .into_iter()
        .filter(|other| *other != version)
        .map(|other| autoit_archive(other, &[]).bytes)
        .next()
        .unwrap();
    let swallowing = Member::holding(&"k".repeat(20), 0, Vec::new(), 0);
    let mut swallowed = autoit_archive(version, &[plain_script(version), swallowing]).bytes;
    let in_its_name = swallowed.len() - 60;
    swallowed.splice(in_its_name..in_its_name + 8, last[..8].iter().copied());
    [
        ("after bytes of no member", [before, b"\0", last].concat()),
        (
            "behind another version's mark",
            [
                &of_the_other_version,
                &written.bytes[of_the_other_version.len()..],
            ]
            .concat(),
        ),
        ("inside another member's header", swallowed),
    ]
}

#[test]
fn a_compiled_autoit_script_not_read_whole_is_incomplete_naming_what_was_left() {
    const REQUIREMENT: &str =
        "A Compiled AutoIt Script Not Read Whole Is Incomplete, Naming What Was Left";
    let bench = Bench::new("autoit-damaged");
    let words = text_holding("", 12);
    for version in Version::ALL {
        let of = |case: &str| format!("{REQUIREMENT} {version:?} {case}");
        let archive_of =
            |member: Member| autoit_archive(version, &[plain_script(version), member]).bytes;
        for (case, file, what) in archives_not_read_whole(version, &words) {
            bench.native(&file, &[]).assert_left(what, &of(case));
        }
        for (case, file) in archives_with_a_member_out_of_reach(version, &words) {
            bench.native(&file, &[]).assert_left(DAMAGED, &of(case));
        }
        let unjudged = autoit_archive(
            version,
            &[
                Member::holding(BEFORE_THE_SCRIPT, 0, words.clone(), 3).with_checksum(7),
                plain_script(version),
            ],
        );
        assert_eq!(
            bench.native(&unjudged.bytes, &[]).verdict,
            "clean",
            "{REQUIREMENT}"
        );

        let whole = archive_of(Member::packed(version, "FILE", &words));
        assert_eq!(bench.native(&whole, &[]).verdict, "clean", "{REQUIREMENT}");

        let first = text_holding("FIRSTMARK", 2);
        let cut_after_its_text = Member::holding(
            "FILE",
            1,
            packed_as(version, first.len() + 50, &symbols_of(&first)),
            first.len() + 50,
        );
        let seen = bench.native(&archive_of(cut_after_its_text), &[]);
        assert!(seen.names("Test.First.UNOFFICIAL"), "{REQUIREMENT}");
        assert!(seen.names(DAMAGED), "{REQUIREMENT}");
    }

    let mut unknown_token = script(&[vec![variable("A"), EQUALS, quoted("words")]]);
    let token_at = unknown_token.len() - 1;
    unknown_token[token_at] = 0x60;
    let member = Member::packed(Version::Ea06, TOKENISED_SCRIPT, &unknown_token);
    bench
        .native(&autoit_archive(Version::Ea06, &[member]).bytes, &[])
        .assert_left(DAMAGED, REQUIREMENT);

    for version in Version::ALL {
        let whole = autoit_archive(version, &[plain_script(version)]).bytes;
        let mark = &whole[..24];
        let words = b"words that belong to another kind of file\n".repeat(20);
        for (case, file) in [
            ("the mark alone", mark.to_vec()),
            ("the mark ahead of other bytes", [mark, &words].concat()),
            (
                "the mark within other bytes",
                [&words[..300], mark, &words].concat(),
            ),
        ] {
            let case = format!("{REQUIREMENT} {version:?} {case}");
            bench.native(&file, &[]).assert_left(DAMAGED, &case);
            bench
                .native(&zipped(&file), &[])
                .assert_left(DAMAGED, &case);
        }
        let case = format!("{REQUIREMENT} {version:?} a script behind other bytes");
        bench
            .native(&[&words[..300], &whole].concat(), &[])
            .assert_left("bytes-in-use", &case);
        for (case, file) in [
            ("behind padding", [&[0; 300][..], &whole].concat()),
            ("a program with the mark", carrying(2_000, mark, 600)),
            (
                "a program with the mark ahead of words",
                carrying(2_000, &[mark, &words].concat(), 0),
            ),
        ] {
            let found = bench.native(&file, &[]);
            assert_eq!(
                found.verdict, "clean",
                "{REQUIREMENT} {version:?} {case}: {}",
                found.findings
            );
        }
    }

    let mark = autoit_archive(Version::Ea05, &[]).bytes;
    let without_a_version = [b"a text about ".as_slice(), &mark[..23], b" and no more"].concat();
    assert_eq!(
        bench.native(&without_a_version, &[]).verdict,
        "clean",
        "{REQUIREMENT}"
    );
}

#[test]
fn a_member_larger_than_a_limit_is_left_out_alone() {
    const REQUIREMENT: &str = "A Member Larger Than A Limit Is Left Out Alone";
    let bench = Bench::new("autoit-limits");
    let first = text_holding("FIRSTMARK", 3);
    let repeated = vec![b'a'; 60_000];
    for version in Version::ALL {
        let archive = autoit_archive(
            version,
            &[
                plain_script(version),
                Member::packed(version, "FILE", &repeated),
                Member::packed(version, "FILE", &first),
            ],
        );

        let seen = bench.native(&archive.bytes, &["--limits.file-size=20000B"]);

        assert!(seen.names("file-size"), "{REQUIREMENT} {}", seen.findings);
        assert!(
            seen.names("Test.First.UNOFFICIAL"),
            "{REQUIREMENT} {}",
            seen.findings
        );
    }
}
