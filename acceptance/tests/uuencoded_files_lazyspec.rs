#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;

use acceptance::uuencoded_text::{each_line_after, in_base64, lines_without_an_end, uuencoded};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const UNPROVED: &str = "--unproved-extra-content";
const BLOCKS_PAST_THE_EXTRA_OBJECTS_ALLOWED: usize = 40;

fn databases(test: &str) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn blocks_reported(
    (directory, compiled): &(ScratchDirectory, CompiledImage),
    contents: &[u8],
    options: &[&str],
) -> Vec<String> {
    let found = objects(directory, &compiled.image, contents, options);
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let all = [&["--every-match"], options].concat();
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn scanned(
    (directory, compiled): &(ScratchDirectory, CompiledImage),
    contents: &[u8],
    settings: &[&str],
) -> Value {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    native_scan(&compiled.image, settings, &input).unwrap()
}

fn named_in(record: &Value) -> Vec<String> {
    record["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|finding| finding["what"].as_str().or(finding["limit"].as_str()))
        .map(str::to_owned)
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn words(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|line| format!("line {line} of an encoded file\n").into_bytes())
        .collect()
}

fn in_gzip(text: &[u8]) -> Vec<u8> {
    let mut packed = GzEncoder::new(Vec::new(), Compression::default());
    packed.write_all(text).unwrap();
    packed.finish().unwrap()
}

fn in_utf_16(text: &[u8]) -> Vec<u8> {
    let units = std::iter::once(0xfeff).chain(text.iter().map(|byte| u16::from(*byte)));
    units.flat_map(u16::to_le_bytes).collect()
}

#[test]
fn the_first_block_of_a_uuencoded_file_is_scanned_as_one_object() {
    const REQUIREMENT: &str = "The First Block Of A Uuencoded File Is Scanned As One Object";
    let made = databases("uuencoded-first-block");
    let text = [words(40), b"MEMBERBODY\n".to_vec()].concat();
    let archive = zip_archive(&[Member::stored("inner", &text)]);

    let found = objects(&made.0, &made.1.image, &uuencoded("a.zip", &archive), &[]);
    assert_eq!(found[0]["type"], "CL_TYPE_UUENCODED", "{REQUIREMENT}");
    assert_eq!(found[1]["type"], "CL_TYPE_ZIP", "{REQUIREMENT}");
    assert_eq!(found[1]["sha256"], sha256(&archive), "{REQUIREMENT}");
    assert_eq!(found[2]["sha256"], sha256(&text), "{REQUIREMENT}");
    assert_eq!(detections(&found[2]), [MEMBER], "{REQUIREMENT}");

    let plain = uuencoded("a", &text);
    let plain = String::from_utf8(plain).unwrap();
    for (case, file, decoded) in [
        ("zeros as spaces", plain.replace('`', " "), text.clone()),
        (
            "two bytes at a line's end",
            plain.replace('\n', "\r\n"),
            text.clone(),
        ),
        (
            "other words after it",
            format!("{plain}and other words\n"),
            text.clone(),
        ),
        (
            "up to a blank line",
            plain
                .replacen("\nM", "\n\nM", 3)
                .replacen("\n\nM", "\nM", 2),
            text[..90].to_vec(),
        ),
    ] {
        assert_eq!(
            blocks_reported(&made, file.as_bytes(), &[]),
            [sha256(&decoded)],
            "{REQUIREMENT}: {case}"
        );
    }
    for (case, file) in [
        ("no name", plain.replacen(" a\n", "\n", 1)),
        ("a mode of two digits", plain.replacen("644", "64", 1)),
        ("nothing encoded", "begin 644 a\n`\nend\n".to_owned()),
    ] {
        assert_eq!(
            blocks_reported(&made, file.as_bytes(), &[]),
            Vec::<String>::new(),
            "{REQUIREMENT}: {case}"
        );
    }
    let whole = scanned(&made, &uuencoded("a", &words(40)), &[]);
    assert_eq!(whole["verdict"], "clean", "{REQUIREMENT}: {whole}");
}

fn texts_holding_one_block_of(contents: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let block = uuencoded("b", contents);
    let after_words =
        |text: &[u8]| [b"Here it is:\n".as_slice(), text, b"\nand no more\n"].concat();
    let block_begun_by = |line: &str| [line.as_bytes(), &block["begin 644 b\n".len()..]].concat();
    vec![
        ("base64", in_base64("b", contents)),
        ("within a text", after_words(&block)),
        (
            "base64 within a text",
            after_words(&in_base64("b", contents)),
        ),
        ("quoted", after_words(&each_line_after("> ", &block))),
        (
            "far into a text, after lines like it",
            [
                b"A long text:\n".to_vec(),
                b"begin 644 x\nbegin 644 x\na line of a long text\n".repeat(4_000),
                block.clone(),
            ]
            .concat(),
        ),
        (
            "a file whose first line has no name",
            block_begun_by("begin 644\n"),
        ),
        (
            "a file whose mode has one digit",
            block_begun_by("begin 0 b\n"),
        ),
        (
            "in a text in UTF-8",
            ["\u{feff}caf\u{e9} \u{2014} o\u{f9}\n".as_bytes(), &block].concat(),
        ),
        ("in UTF-16", in_utf_16(&after_words(&block))),
        (
            "a UTF-16 file without a mark",
            in_utf_16(&block)[2..].to_vec(),
        ),
        ("a UTF-16 file", in_utf_16(&block)),
    ]
}

fn returned(text: &[u8]) -> Vec<u8> {
    text.iter()
        .map(|byte| if *byte == b'\n' { b'\r' } else { *byte })
        .collect()
}

type TextAndItsBlocks = (&'static str, Vec<u8>, Vec<String>, Vec<String>);

fn texts_with_a_block_written_otherwise(second: &[u8]) -> [TextAndItsBlocks; 4] {
    let in_lines = in_base64("b", second);
    let first_line = in_lines.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    let padded = (
        "base64 that goes on behind padding",
        [&in_lines[..first_line], b"QQ==\n", &in_lines[first_line..]].concat(),
        vec![],
        vec![sha256(&[b"A", second].concat())],
    );
    let no_end = (
        "a first block with no end",
        lines_without_an_end("a", second),
        vec![sha256(second)],
        vec![sha256(second)],
    );
    let like_a_message = (
        "a text whose first line looks like a header's",
        [b"X-Id: 1\nFROM: a\nwords\n", &uuencoded("b", second)[..]].concat(),
        vec![],
        vec![sha256(second)],
    );
    let shell_archive = (
        "a shell archive behind a block",
        [
            uuencoded("a", &words(9)),
            each_line_after("X", &uuencoded("b", second)),
        ]
        .concat(),
        vec![sha256(&words(9))],
        vec![sha256(&words(9)), sha256(second)],
    );
    [padded, no_end, like_a_message, shell_archive]
}

#[test]
fn every_encoded_block_of_a_text_is_scanned_in_native_mode() {
    const REQUIREMENT: &str = "Every Encoded Block Of A Text Is Scanned In Native Mode";
    let made = databases("uuencoded-every-block");
    let first = words(30);
    let second = [words(50), b"MEMBERBODY\n".to_vec()].concat();
    let two_blocks = [
        uuencoded("a", &first),
        b"between\n".to_vec(),
        uuencoded("b", &second),
    ];
    let holding_one = texts_holding_one_block_of(&second)
        .into_iter()
        .map(|(case, text)| (case, text, vec![], vec![sha256(&second)]));
    let holding_two = (
        "a second block",
        two_blocks.concat(),
        vec![sha256(&first)],
        vec![sha256(&first), sha256(&second)],
    );
    let short = [words(5), b"MEMBERBODY\n".to_vec()].concat();
    let behind_returns = (
        "a block whose lines end in returns, within the first line",
        [
            returned(&uuencoded("b", &short)),
            b"\n".to_vec(),
            uuencoded("a", &first)["begin 644 a\n".len()..].to_vec(),
        ]
        .concat(),
        vec![sha256(&first)],
        vec![sha256(&first), sha256(&short)],
    );
    let ending_in_a_low_byte = [
        b"MEMBERBODY\n and more of its words and more",
        &[4, 0, 0][..],
    ]
    .concat();
    let trimmed = (
        "a first block whose lines lost the blanks at their ends",
        uuencoded("a", &ending_in_a_low_byte)
            .split(|byte| *byte == b'\n')
            .flat_map(|line| {
                let blank = String::from_utf8_lossy(line).replace('`', " ");
                format!("{}\n", blank.trim_end()).into_bytes()
            })
            .collect(),
        vec![sha256(&[&ending_in_a_low_byte[..42], &[0; 3]].concat())],
        vec![
            sha256(&[&ending_in_a_low_byte[..42], &[0; 3]].concat()),
            sha256(&ending_in_a_low_byte),
        ],
    );
    let others = [holding_two, behind_returns, trimmed]
        .into_iter()
        .chain(texts_with_a_block_written_otherwise(&second));
    for (case, text, proved, every) in holding_one.chain(others) {
        assert_eq!(
            blocks_reported(&made, &text, &[]),
            proved,
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            blocks_reported(&made, &text, &[UNPROVED]),
            every,
            "{REQUIREMENT}: {case}"
        );
        let record = scanned(&made, &text, &[]);
        assert_eq!(
            record["detections"][0]["name"], MEMBER,
            "{REQUIREMENT}: {case}: {record}"
        );
        assert_eq!(
            named_in(&record),
            ["uuencoded-file"],
            "{REQUIREMENT}: {case}: {record}"
        );
    }
}

type WrittenOtherwise = (&'static str, fn(&str) -> String);

const WRITTEN_IN_THE_PLAIN_FORM: [WrittenOtherwise; 6] = [
    ("as it is", str::to_owned),
    ("zeros as spaces", |plain| plain.replace('`', " ")),
    ("two bytes at a line's end", |plain| {
        plain.replace('\n', "\r\n")
    }),
    ("nothing behind its last line", |plain| {
        plain.trim_end().to_owned()
    }),
    ("blank lines behind it", |plain| format!("{plain}\n\r\n\n")),
    ("a name of two words", |plain| {
        plain.replacen(" a\n", " a name\n", 1)
    }),
];

const WRITTEN_IN_ANOTHER_FORM: [WrittenOtherwise; 15] = [
    ("two blocks", |plain| plain.repeat(2)),
    ("words behind it", |plain| {
        format!("{plain}and other words\n")
    }),
    ("words ahead of it", |plain| format!("Here it is:\n{plain}")),
    ("a blank line ahead of its data", |plain| {
        plain.replacen('\n', "\n\n", 1)
    }),
    ("a mode of one digit", |plain| plain.replacen("644", "0", 1)),
    ("a mode of four digits", |plain| {
        plain.replacen("644", "0644", 1)
    }),
    ("a mode in other digits", |plain| {
        plain.replacen("644", "684", 1)
    }),
    ("no name", |plain| plain.replacen(" a\n", "\n", 1)),
    ("no end line", |plain| plain.replacen("end\n", "", 1)),
    ("no line of length zero", |plain| {
        plain.replacen("`\nend\n", "end\n", 1)
    }),
    ("a line longer than its length", |plain| {
        plain.replacen("\nM", "\nMAAAA\nM", 2)
    }),
    ("a line with a checksum", |plain| {
        plain.replacen("\n`\n", "\n#0V%TA\n`\n", 1)
    }),
    ("quoted", |plain| {
        format!("You wrote:\n> {}\n", plain.trim_end().replace('\n', "\n> "))
    }),
    ("a file in another format behind it", |plain| {
        format!("{plain}{{\\rtf1 words}}")
    }),
    ("line ends of two kinds", |plain| {
        plain.replacen('\n', "\r\n", 2)
    }),
];

#[test]
fn only_a_uuencoded_file_in_its_plain_form_is_not_named() {
    const REQUIREMENT: &str = "Only A Uuencoded File In Its Plain Form Is Not Named";
    let made = databases("uuencoded-plain-form");
    let named = |file: &[u8]| named_in(&scanned(&made, file, &[]));
    let plain = String::from_utf8(uuencoded("a", &words(40))).unwrap();
    for (case, written) in WRITTEN_IN_THE_PLAIN_FORM {
        let record = scanned(&made, written(&plain).as_bytes(), &[]);
        assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {case}");
    }
    let in_an_archive = zip_archive(&[Member::stored("a.uue", plain.as_bytes())]);
    assert_eq!(
        named(&in_an_archive),
        Vec::<String>::new(),
        "{REQUIREMENT}: in an archive"
    );
    for (case, written) in WRITTEN_IN_ANOTHER_FORM {
        assert_eq!(
            named(written(&plain).as_bytes()),
            ["uuencoded-file"],
            "{REQUIREMENT}: {case}"
        );
    }
    let speaking_of_another = |line: &str| uuencoded("a", format!("words\n{line}").as_bytes());
    for (case, file) in [
        ("in base64", in_base64("a", &words(40))),
        ("in UTF-16", in_utf_16(plain.as_bytes())),
        ("in another", uuencoded("a", plain.as_bytes())),
        ("of a tab", speaking_of_another("begin\t644 a\n#0V%T\n")),
        (
            "of other letters",
            speaking_of_another("BEGIN 644 a\n#0V%T\n"),
        ),
        (
            "of base64",
            speaking_of_another("begin-base64 644 a\nQUJD\n"),
        ),
    ] {
        assert_eq!(named(&file), ["uuencoded-file"], "{REQUIREMENT}: {case}");
    }
}

fn a_message_known_by_its_header(attached: &[u8]) -> Vec<u8> {
    [
        &b"X-Id: 1\nFROM: a\nTO: b\n\n"[..],
        &in_base64("a", attached),
    ]
    .concat()
}

fn a_uuencoded_attachment_is_read_as_its_message_is(
    made: &(ScratchDirectory, CompiledImage),
    requirement: &str,
) {
    let attached = |file: &[u8]| {
        [
            &b"From: a@b.c\nTo: d@e.f\nSubject: s\nContent-Type: application/x\n\
Content-Transfer-Encoding: base64\n\n"[..],
            &in_base64("a", file)["begin-base64 644 a\n".len()..],
        ]
        .concat()
    };
    let within_another = |file: &[u8]| uuencoded("a", file);
    let second = words(7);
    let two_blocks = [uuencoded("a", &words(3)), within_another(&second)].concat();
    let behind_words = [&b"Here it is:\n"[..], &two_blocks].concat();
    for file in [two_blocks, behind_words] {
        let found = objects(&made.0, &made.1.image, &attached(&file), &[UNPROVED]);
        let times = found
            .iter()
            .filter(|object| object["sha256"] == sha256(&second));
        assert_eq!(times.count(), 1, "{requirement}: {found:#?}");
    }
    let two_in_another = within_another(&uuencoded("a", &words(20)).repeat(2));
    let record = scanned(made, &attached(&two_in_another), &[]);
    assert_eq!(record["verdict"], "clean", "{requirement}: {record}");
    let plain = attached(&uuencoded("a", &words(20)));
    let no_second_reading = &["--limits.extra-content-objects=0"];
    let record = scanned(made, &plain, no_second_reading);
    assert!(
        named_in(&record).contains(&"uuencoded-file".to_owned()),
        "{requirement}: {record}"
    );

    let objects_of_those_within_others = |depth: usize| {
        let file = (0..depth).fold(words(20), |inner, _| within_another(&inner));
        let found = objects(&made.0, &made.1.image, &attached(&file), &[UNPROVED]);
        found.len()
    };
    let [few, more, most] = [3, 6, 9].map(objects_of_those_within_others);
    assert_eq!(most - more, more - few, "{requirement}");
}

#[test]
fn a_block_in_a_mail_messages_text_is_scanned_once() {
    const REQUIREMENT: &str = "A Block In A Mail Message's Text Is Scanned Once";
    let made = databases("uuencoded-in-mail");
    let first = words(3);
    let second = words(7);
    let message = [
        b"From: a@b.c\nTo: d@e.f\nSubject: s\nContent-Type: text/plain\n\n".to_vec(),
        uuencoded("a", &first),
        b"begin with this\n and end\n".to_vec(),
        uuencoded("b", &second),
    ]
    .concat();
    let found = objects(&made.0, &made.1.image, &message, &[UNPROVED]);
    let deepest = found
        .iter()
        .filter_map(|object| object["depth"].as_u64())
        .max();
    assert_eq!(deepest, Some(1), "{REQUIREMENT}: {found:#?}");
    for block in [&first, &second] {
        let times = found
            .iter()
            .filter(|object| object["sha256"] == sha256(block));
        assert_eq!(times.count(), 1, "{REQUIREMENT}: {found:#?}");
    }
    let record = scanned(&made, &message, &[]);
    assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {record}");

    let innermost = words(40);
    let nested = (0..6).fold(innermost.clone(), |inner, _| {
        a_message_known_by_its_header(&inner)
    });
    let found = objects(&made.0, &made.1.image, &nested, &[UNPROVED]);
    let times = found
        .iter()
        .filter(|object| object["sha256"] == sha256(&innermost));
    assert_eq!(times.count(), 1, "{REQUIREMENT}: {found:#?}");

    a_uuencoded_attachment_is_read_as_its_message_is(&made, REQUIREMENT);
    let of_no_mode = String::from_utf8(message)
        .unwrap()
        .replacen("begin 644 a", "begin a.exe", 1);
    let record = scanned(&made, of_no_mode.as_bytes(), &[]);
    assert_eq!(
        named_in(&record),
        ["uuencoded-file"],
        "{REQUIREMENT}: {record}"
    );
}

#[test]
fn every_encoded_block_of_a_text_is_scanned_in_native_mode_while_its_copy_fits() {
    const REQUIREMENT: &str = "Every Encoded Block Of A Text Is Scanned In Native Mode";
    const MOST_BYTES_COPIED: usize = 1024 * 1024;
    let made = databases("uuencoded-copied-texts");
    let block = uuencoded("b", &[words(50), b"MEMBERBODY\n".to_vec()].concat());
    let text_of = |length: usize| {
        let line = b"other words of a text\n";
        let mut text: Vec<u8> = line.iter().copied().cycle().take(length).collect();
        text.truncate(length - block.len() - 1);
        [&text, &b"\n"[..], &block].concat()
    };
    for (length, verdict) in [
        (MOST_BYTES_COPIED, "detected"),
        (MOST_BYTES_COPIED + 1, "incomplete"),
    ] {
        let text = text_of(length);
        let record = scanned(&made, &in_gzip(&text), &[]);
        assert_eq!(record["verdict"], verdict, "{REQUIREMENT}: {record}");
        assert_eq!(
            named_in(&record),
            ["uuencoded-file"],
            "{REQUIREMENT}: {record}"
        );
        let as_it_stands = scanned(&made, &text, &[]);
        assert_eq!(as_it_stands["verdict"], "detected", "{REQUIREMENT}");
    }
}

#[test]
fn encoded_blocks_a_limit_leaves_out_are_named() {
    const REQUIREMENT: &str = "Encoded Blocks A Limit Leaves Out Are Named";
    let made = databases("uuencoded-limits");
    let many = (0..BLOCKS_PAST_THE_EXTRA_OBJECTS_ALLOWED)
        .flat_map(|at| uuencoded("a", &words(at + 5)))
        .collect::<Vec<u8>>();
    let nested = (0..5).fold(words(5), |inner, _| uuencoded("a", &inner));
    for (case, text, setting, limit) in [
        (
            "many blocks",
            &many,
            "--limits.extra-content-objects=10",
            "extra-content-objects",
        ),
        ("nested", &nested, "--limits.depth=3", "depth"),
        (
            "no memory to decode in",
            &many,
            "--memory.extra-content=1KiB",
            "extra-content",
        ),
    ] {
        let record = scanned(&made, text, &[setting]);
        assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {case}");
        let mut named = named_in(&record);
        named.dedup();
        named.retain(|name| name != "uuencoded-file");
        assert_eq!(named, [limit], "{REQUIREMENT}: {case}: {record}");
        let unlimited = named_in(&scanned(&made, text, &[]));
        assert!(
            unlimited.iter().all(|name| name == "uuencoded-file"),
            "{REQUIREMENT}: {case}: {unlimited:?}"
        );
    }
}

#[test]
fn text_that_only_starts_like_uuencoding_names_nothing() {
    const REQUIREMENT: &str = "Text That Only Starts Like Uuencoding Names Nothing";
    let made = databases("uuencoded-ordinary-texts");
    for text in [
        "begin transaction;\ninsert into a values (1);\ncommit;\n",
        "BEGIN 100 things\nupdate a set b = 1;\nEND\n",
        "begin transaction;\ninsert into a values (1);\nend;\n",
        "begin 999 records\nfrom the table of names\nend\n",
        "begin 999 records\nx\nend\n",
        "begin 999 records\nTHE FIRST OF ALL OF THEM\nwords\n",
        "begin 999 records\n#0V%T\nwords and words\n",
        "begin\n  require 'x'\nrescue LoadError\n  puts 'no'\nend\n",
        "a list of files\nbegin 644 cat.txt\n#0V%T\n`\nend\nas an example\n",
    ] {
        let record = scanned(&made, text.as_bytes(), &[]);
        assert_eq!(
            record["verdict"], "clean",
            "{REQUIREMENT}: {text}: {record}"
        );
    }
}
