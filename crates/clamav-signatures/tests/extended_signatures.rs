#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::format_collect
)]

use debar_clamav_signatures::{
    Account, DatabaseError, DatabaseFile, LineOutcome, MalformedBody, MalformedExtendedLine,
    compile,
};
use debar_image::{
    ExecutableAnchor, Image, ImageBuilder, PatternSignatureId, Placement, RecordedOutcome,
    SignatureGroup,
};
use md5::{Digest as _, Md5};

const GENERIC: SignatureGroup = SignatureGroup(0);

fn compile_ndb(name: &str, text: &str) -> Result<(Vec<u8>, Account), DatabaseError> {
    let files = [DatabaseFile {
        name,
        contents: text.as_bytes(),
    }];
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder)?;
    Ok((builder.finish().unwrap(), account))
}

fn outcomes(text: &str) -> Vec<LineOutcome> {
    compile_ndb("test.ndb", text).unwrap().1.files[0]
        .lines
        .clone()
}

fn malformed(text: &str) -> MalformedExtendedLine {
    match compile_ndb("test.ndb", text) {
        Err(DatabaseError::MalformedExtendedLine { reason, .. }) => reason,
        other => panic!("expected a malformed line, got {other:?}"),
    }
}

fn placements(text: &str) -> Vec<Placement> {
    placements_in(text, GENERIC)
}

fn placements_in(text: &str, group: SignatureGroup) -> Vec<Placement> {
    let (bytes, _) = compile_ndb("test.ndb", text).unwrap();
    let image = Image::open(&bytes).unwrap();
    let group = image.pattern_group(group).unwrap().unwrap();
    (0..group.signature_count())
        .map(|index| {
            group
                .signature(PatternSignatureId(u32::try_from(index).unwrap()))
                .unwrap()
        })
        .filter(|record| matches!(record.outcome, RecordedOutcome::Detection(_)))
        .map(|record| record.placement)
        .collect()
}

fn detections_in(image: &Image<'_>, group: SignatureGroup) -> usize {
    let group = image.pattern_group(group).unwrap().unwrap();
    (0..group.signature_count())
        .filter(|index| {
            matches!(
                group
                    .signature(PatternSignatureId(u32::try_from(*index).unwrap()))
                    .unwrap()
                    .outcome,
                RecordedOutcome::Detection(_)
            )
        })
        .count()
}

#[test]
fn a_generic_line_is_compiled_under_its_unofficial_name() {
    let (bytes, account) = compile_ndb("local.ndb", "Test.Body-1:0:*:4142434445\n").unwrap();
    let image = Image::open(&bytes).unwrap();
    let group = image.pattern_group(GENERIC).unwrap().unwrap();
    let record = group.signature(PatternSignatureId(0)).unwrap();
    let RecordedOutcome::Detection(name) = record.outcome else {
        panic!("an extended signature is a detection")
    };

    assert_eq!(account.files[0].lines, [LineOutcome::Compiled]);
    assert_eq!(account.files[0].kind, "extended signatures");
    assert_eq!(
        image.signature_name(name).unwrap().text,
        "Test.Body-1.UNOFFICIAL"
    );
}

#[test]
fn every_line_has_one_outcome() {
    let text = "\
#a comment
Test.Level:0:*:41424344:235
Test.Max:0:*:41424344:1:233
Test.EmptyMax:0:*:41424344:1:
Test.Target15:15:*:41424344
Test.Pe:1:*:4142434445
Test.EntryPoint:1:EP+0:4142434445
Test.Macro:0:$3$:4142434445
Test.Generic:*:*:4142434445
";
    assert_eq!(
        outcomes(text),
        [
            LineOutcome::Comment,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::TargetNotLoaded,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::NeverReports,
            LineOutcome::Compiled,
        ]
    );
}

#[test]
fn a_line_left_out_by_its_level_is_not_checked_further() {
    assert_eq!(
        outcomes("Test.Skipped:0:*:zz:300:abc\nTest.Skipped2:abc:*:4142:300\n"),
        [
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::OutsideFunctionalityLevel
        ]
    );
}

#[test]
fn a_malformed_line_fails_the_whole_compile() {
    assert_eq!(
        malformed("Test.Few:0:*\n"),
        MalformedExtendedLine::TooFewFields
    );
    assert_eq!(
        malformed("Test.Many:0:*:41424344:1:300:x\n"),
        MalformedExtendedLine::TooManyFields
    );
    assert_eq!(malformed("\n"), MalformedExtendedLine::TooFewFields);
    assert_eq!(
        malformed(":0:*:41424344\n"),
        MalformedExtendedLine::EmptyName
    );
    assert_eq!(
        malformed("Test.Level:0:*:41424344: 5\n"),
        MalformedExtendedLine::LevelNotDigits
    );
    assert_eq!(
        malformed("Test.Target:-1:*:41424344\n"),
        MalformedExtendedLine::TargetNotANumber
    );
    assert_eq!(
        malformed("Test.Ep:0:EP+0:41424344\n"),
        MalformedExtendedLine::ExecutableOffsetOnTarget { target: 0 }
    );
    assert_eq!(
        malformed("Test.Eof:0:EOF+5:41424344\n"),
        MalformedExtendedLine::OffsetMalformed
    );
    assert!(matches!(
        malformed("Test.Space:0:*:41424344 \n"),
        MalformedExtendedLine::Body(MalformedBody::UnfinishedByte { .. })
    ));
}

#[test]
fn bodies_the_format_rejects_fail_the_compile() {
    for (body, reason) in [
        ("4142", MalformedBody::PlainBodyTooShort { shortest: 3 }),
        ("41??42", MalformedBody::NoFixedPairInPart),
        ("????", MalformedBody::NoFixedPairInPart),
        ("4142*43", MalformedBody::PartTooShort),
        ("*41424344", MalformedBody::EmptyPart),
        ("41424344*", MalformedBody::EmptyPart),
        ("4142**4344", MalformedBody::EmptyPart),
        (
            "4142(43|44*45)",
            MalformedBody::UnsupportedInsideAlternatives { at: 10 },
        ),
        (
            "4142!(43|44??)",
            MalformedBody::NegatedGenericAlternatives { at: 4 },
        ),
        (
            "4142!(43|)",
            MalformedBody::NegatedGenericAlternatives { at: 4 },
        ),
        (
            "4142!(|)43",
            MalformedBody::NegatedGenericAlternatives { at: 4 },
        ),
        ("414243()44", MalformedBody::Empty),
        (
            "4142434445[0-33]46",
            MalformedBody::MisplacedLoneByteDistance { at: 10 },
        ),
    ] {
        assert_eq!(
            malformed(&format!("Test.Body:0:*:{body}\n")),
            MalformedExtendedLine::Body(reason),
            "{body}"
        );
    }
}

#[test]
fn two_plain_bytes_are_a_body_for_one_kind_of_file_but_not_at_one_position_in_a_windows_executable()
{
    let offsets = ["*", "0", "0,5", "1", "EOF-5", "EOF-5,5"];
    let in_an_executable = [
        "EP+0",
        "EP-4096,4096",
        "S0+0",
        "S0+0,9",
        "SL+0",
        "SE0",
        "SE0,4",
        "VI",
    ];
    let loads = |file: &str, target: u32, offset: &str, body: &str| {
        let line = format!("Test.Short:{target}:{offset}:{body}\n");
        match compile_ndb(file, &line) {
            Ok(_) => true,
            Err(DatabaseError::MalformedExtendedLine {
                reason: MalformedExtendedLine::Body(MalformedBody::PlainBodyTooShort { .. }),
                ..
            }) => false,
            Err(other) => panic!("{line}: {other:?}"),
        }
    };
    for file in ["test.ndb", "test.ndu", "test.sdb"] {
        for target in 0..15 {
            let executable = [1, 6, 9].contains(&target);
            for offset in offsets
                .iter()
                .chain(in_an_executable.iter().filter(|_| executable))
            {
                let expected = match target {
                    0 => false,
                    1 => *offset == "*" || *offset == "VI" || offset.contains(','),
                    _ => true,
                };
                assert_eq!(
                    loads(file, target, offset, "4142"),
                    expected,
                    "{file}: {target}:{offset}"
                );
                assert!(
                    !loads(file, target, offset, "41"),
                    "{file}: {target}:{offset}"
                );
                assert!(
                    loads(file, target, offset, "414243"),
                    "{file}: {target}:{offset}"
                );
            }
        }
    }
    assert!(matches!(
        compile_ndb("test.db", "Test.Short=4142\n"),
        Err(DatabaseError::MalformedExtendedLine { .. })
    ));
}

#[test]
fn bodies_using_every_element_compile() {
    let text = "\
Test.Nibbles:0:*:41??4?4??2434445
Test.Star:0:*:41424344*45464748
Test.Gaps:0:*:4142{3}4344{4-6}4546{-5}4748{5-}4950
Test.ZeroGap:0:*:41424344{0}45464748
Test.Brackets:0:*:41[2-3]4243444546[0-1]47
Test.Choices:0:*:4142(43|44)(4546|4748)(49|4a4b|4c??)4d4e
Test.Negated:0:*:4142!(43|44)!(4546|4748)4950
Test.Nested:0:*:4142(43(44|45)|46)4748
Test.Classes:0:*:(B)414243(W)44(L)4546(B)
Test.Negated.Edge:0:*:414243!(B)
Test.BytesOrNone:0:*:41424344(4546|)(|47)(48(49|)(|)|)4a(4b|)
";
    assert!(
        outcomes(text)
            .iter()
            .all(|outcome| *outcome == LineOutcome::Compiled)
    );
}

#[test]
fn a_lone_byte_beside_a_part_is_not_among_the_elements_a_prefilter_is_made_from() {
    for body in [
        "82[0-4]!(8181)9292",
        "92[1-3]9181",
        "9292(8181|92)82[1-3]91",
    ] {
        assert_eq!(
            outcomes(&format!("Test.Body:0:*:{body}\n")),
            [LineOutcome::Compiled],
            "{body}"
        );
    }
    for body in ["82[0-4]92(8181|9292)9292", "92[1-2]91(8181|9291)9293"] {
        assert_eq!(
            malformed(&format!("Test.Body:0:*:{body}\n")),
            MalformedExtendedLine::Body(MalformedBody::NoPrefilterInPart),
            "{body}"
        );
    }
}

#[test]
fn alternatives_of_one_byte_each_are_an_element_a_prefilter_is_made_from_and_no_others_are() {
    for before in [
        "(4?|50)",
        "(??|50)",
        "((41|61))",
        "(41|)",
        "(41||42)",
        "((41|)|42)",
        "(4142|43)",
    ] {
        for body in [
            format!("{before}(4243|4445)4647"),
            format!("4142*{before}(4243|4445)4647"),
        ] {
            assert_eq!(
                outcomes(&format!("Test.Body:0:*:{body}\n")),
                [LineOutcome::Compiled],
                "{body}"
            );
        }
        for body in [
            format!("{before}41(4243|4445)4647"),
            format!("41{before}4243"),
        ] {
            assert_eq!(
                malformed(&format!("Test.Body:0:*:{body}\n")),
                MalformedExtendedLine::Body(MalformedBody::NoPrefilterInPart),
                "{body}"
            );
            assert_eq!(
                outcomes(&format!("Test.Body:3:*:{body}\n")),
                [LineOutcome::Compiled],
                "{body}"
            );
        }
    }
    for body in ["(41|61)42(4243|4445)4647", "41(41|61)4243"] {
        assert_eq!(
            outcomes(&format!("Test.Body:0:*:{body}\n")),
            [LineOutcome::Compiled],
            "{body}"
        );
    }
    assert_eq!(
        malformed("Test.Body:0:*:(41|61)(4243|4445)4647\n"),
        MalformedExtendedLine::Body(MalformedBody::NoPrefilterInPart)
    );
}

#[test]
fn offsets_are_read_into_placements() {
    let text = "\
Test.Anywhere:0:*:4142434445
Test.At:0:32:4142434445
Test.Range:0:30,2:4142434445
Test.Eof:0:EOF-40:4142434445
Test.EofRange:0:EOF-42,2:4142434445
Test.Empty:0::4142434445
Test.Comma:0:7,:4142434445
";
    assert_eq!(
        placements(text),
        [
            Placement::Anywhere,
            Placement::FromStart {
                distance: 32,
                shift: 0
            },
            Placement::FromStart {
                distance: 30,
                shift: 2
            },
            Placement::BeforeEnd {
                distance: 40,
                shift: 0
            },
            Placement::BeforeEnd {
                distance: 42,
                shift: 2
            },
            Placement::FromStart {
                distance: 0,
                shift: 0
            },
            Placement::FromStart {
                distance: 7,
                shift: 0
            },
        ]
    );
}

#[test]
fn potentially_unwanted_extended_files_compile_into_their_own_category() {
    let (bytes, account) = compile_ndb("local.ndu", "PUA.Test:0:*:4142434445\n").unwrap();
    let image = Image::open(&bytes).unwrap();
    let record = image
        .pattern_group(GENERIC)
        .unwrap()
        .unwrap()
        .signature(PatternSignatureId(0))
        .unwrap();

    assert_eq!(
        account.files[0].kind,
        "extended signatures, potentially unwanted"
    );
    assert_eq!(record.category, debar_image::Category::PotentiallyUnwanted);
}

#[test]
fn an_ignore_list_drops_an_extended_signature_before_it_is_checked() {
    let files = [
        DatabaseFile {
            name: "a.ign2",
            contents: b"Test.Ignored\n",
        },
        DatabaseFile {
            name: "b.ndb",
            contents: b"Test.Ignored:0:*:zz\nTest.Kept:0:*:4142434445\n",
        },
    ];
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder).unwrap();

    assert_eq!(
        account.files[1].lines,
        [LineOutcome::Ignored, LineOutcome::Compiled]
    );
}

#[test]
fn an_empty_extended_file_fails_the_compile() {
    assert!(matches!(
        compile_ndb("empty.ndb", ""),
        Err(DatabaseError::EmptyDatabaseFile { .. })
    ));
}

#[test]
fn each_target_compiles_into_its_own_group() {
    let text = "\
Test.Generic:0:*:4142434445
Test.Pe:1:*:4142434445
Test.Elf:6:*:4142434445
Test.Ascii:7:*:4142434445
Test.Other:14:*:4142434445
";
    let (bytes, account) = compile_ndb("test.ndb", text).unwrap();
    let image = Image::open(&bytes).unwrap();

    assert!(
        account.files[0]
            .lines
            .iter()
            .all(|outcome| *outcome == LineOutcome::Compiled)
    );
    for target in [0, 1, 6, 7, 14] {
        assert_eq!(
            detections_in(&image, SignatureGroup(target)),
            1,
            "target {target}"
        );
    }
    assert!(image.pattern_group(SignatureGroup(2)).unwrap().is_none());
}

#[test]
fn executable_offsets_are_read_into_positions_in_an_executable() {
    let text = "\
Test.AfterEp:1:EP+10:4142434445
Test.BeforeEp:1:EP-4,8:4142434445
Test.Section:1:S2+16,4:4142434445
Test.Last:1:SL+0:4142434445
Test.Whole:1:SE3:4142434445
Test.WholeShifted:1:SE0,5:4142434445
Test.VersionInfo:1:VI:4142434445
Test.Eof:1:EOF-20:4142434445
Test.Absolute:1:100:4142434445
";
    let in_executable = |anchor, shift| Placement::InExecutable { anchor, shift };
    assert_eq!(
        placements_in(text, SignatureGroup(1)),
        [
            in_executable(ExecutableAnchor::AfterEntryPoint { distance: 10 }, 0),
            in_executable(ExecutableAnchor::BeforeEntryPoint { distance: 4 }, 8),
            in_executable(
                ExecutableAnchor::SectionStart {
                    section: 2,
                    distance: 16
                },
                4
            ),
            in_executable(ExecutableAnchor::LastSectionStart { distance: 0 }, 0),
            in_executable(
                ExecutableAnchor::WholeSection {
                    section: 3,
                    start_only_from_length: Some(262_144)
                },
                0
            ),
            in_executable(
                ExecutableAnchor::WholeSection {
                    section: 0,
                    start_only_from_length: None
                },
                5
            ),
            in_executable(ExecutableAnchor::VersionInformation, 0),
            in_executable(ExecutableAnchor::BeforeEnd { distance: 20 }, 0),
            Placement::FromStart {
                distance: 100,
                shift: 0
            },
        ]
    );
}

#[test]
fn an_executable_offset_outside_an_executable_target_fails_the_compile() {
    assert_eq!(
        malformed("Test.Ep:0:EP+0:4142434445\n"),
        MalformedExtendedLine::ExecutableOffsetOnTarget { target: 0 }
    );
    assert_eq!(
        malformed("Test.Ep:7:S1+0:4142434445\n"),
        MalformedExtendedLine::ExecutableOffsetOnTarget { target: 7 }
    );
}

#[test]
fn executable_offsets_follow_the_formats_lenient_grammar() {
    let text = "\
Test.EmptyEp:1:EP+:4142434445
Test.EmptySection:1:SE:4142434445
Test.Trailing:1:S1+2junk:4142434445
Test.VersionInfoAnything:1:VIrest:4142434445
Test.WholeSectionChoice:1:SE1:41(42|43)434445
";
    let in_executable = |anchor, shift| Placement::InExecutable { anchor, shift };
    assert_eq!(
        placements_in(text, SignatureGroup(1)),
        [
            in_executable(ExecutableAnchor::AfterEntryPoint { distance: 0 }, 0),
            in_executable(
                ExecutableAnchor::WholeSection {
                    section: 0,
                    start_only_from_length: Some(262_144)
                },
                0
            ),
            in_executable(
                ExecutableAnchor::SectionStart {
                    section: 1,
                    distance: 2
                },
                0
            ),
            in_executable(ExecutableAnchor::VersionInformation, 0),
            in_executable(
                ExecutableAnchor::WholeSection {
                    section: 1,
                    start_only_from_length: None
                },
                0
            ),
        ]
    );
    for offset in ["SE1+5", "S1+", "S+1", "EP+x", "Sx"] {
        assert_eq!(
            malformed(&format!("Test.Bad:1:{offset}:4142434445\n")),
            MalformedExtendedLine::OffsetMalformed,
            "{offset}"
        );
    }
}

fn digest(text: &str) -> String {
    Md5::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn basic_outcome(ignored: &str, line: &str) -> Result<LineOutcome, DatabaseError> {
    let files = [("a.ign2", ignored), ("own.db", line)].map(|(name, contents)| DatabaseFile {
        name,
        contents: contents.as_bytes(),
    });
    let account = compile(&files, &mut ImageBuilder::new())?;
    let own = account.files.iter().find(|file| file.file == "own.db");
    Ok(own.unwrap().lines[0])
}

#[test]
fn a_basic_line_is_ignored_by_its_name_and_by_the_digest_of_the_whole_line_before_its_body_is_read()
{
    for line in ["Own.A=41424344", "Own.A=4142zz", "Own.A==41424344"] {
        for ignored in ["Own.A\n".to_owned(), format!("Own.A:{}\n", digest(line))] {
            assert_eq!(
                basic_outcome(&ignored, line).unwrap(),
                LineOutcome::Ignored,
                "{line} {ignored}"
            );
        }
    }
    let by_the_name = format!("Own.A:{}\n", digest("Own.A"));
    assert_eq!(
        basic_outcome(&by_the_name, "Own.A=41424344").unwrap(),
        LineOutcome::Compiled
    );
}

#[test]
fn a_basic_line_may_be_8190_characters_long() {
    let line = |digits: usize| format!("Own.Name={}", "41".repeat(digits / 2));
    let longest = format!("{}{}", "N", line(8180));
    assert_eq!(longest.len(), 8190);
    assert_eq!(
        basic_outcome("# none\n", &longest).unwrap(),
        LineOutcome::Compiled
    );
    assert!(matches!(
        basic_outcome("# none\n", &format!("N{longest}")),
        Err(DatabaseError::MalformedExtendedLine {
            reason: MalformedExtendedLine::TooLong,
            ..
        })
    ));
}
