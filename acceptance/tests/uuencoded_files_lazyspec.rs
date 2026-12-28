#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;

use acceptance::binhex::BinHexFile;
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
            "in a shell archive",
            after_words(&each_line_after("X", &block)),
        ),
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
    for (case, text, proved, every) in holding_one.chain([holding_two, behind_returns, trimmed]) {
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
            Vec::<String>::new(),
            "{REQUIREMENT}: {case}: {record}"
        );
    }
}

#[test]
fn a_uuencoded_block_not_read_to_its_end_is_named() {
    const REQUIREMENT: &str = "A Uuencoded Block Not Read To Its End Is Named";
    let made = databases("uuencoded-damaged");
    let whole = String::from_utf8(uuencoded("a", &words(40))).unwrap();
    let (lines_before, last_line) = whole.rsplit_once("\nM").unwrap();
    let no_end = String::from_utf8(lines_without_an_end("a", &words(40))).unwrap();
    assert_eq!(
        blocks_reported(&made, no_end.as_bytes(), &[UNPROVED]),
        [sha256(&words(40))],
        "{REQUIREMENT}: the lines that decode are scanned once"
    );
    for ahead in ["", "a line of words\n"] {
        for (case, text, named) in [
            ("whole", whole.clone(), vec![]),
            ("no end", no_end.clone(), vec!["damaged-structure"]),
            (
                "a line that does not decode",
                whole
                    .replacen("\nM", "\nsome words\nM", 2)
                    .replacen("\nsome words\nM", "\nM", 1),
                vec!["uuencoded-file", "damaged-structure"],
            ),
            (
                "a line longer than its count",
                whole.replacen("\n`", "\n%=V]R9', and words\n`", 1),
                vec!["uuencoded-file"],
            ),
            (
                "a zero byte within a line",
                format!("{lines_before}\nM\0{last_line}"),
                vec!["damaged-structure"],
            ),
            (
                "a block behind a zero byte in the line that ends another",
                format!("{whole}{whole}").replacen("end\nbegin", "end\0begin", 1),
                vec!["damaged-structure"],
            ),
            (
                "another alphabet",
                "begin 644 words.txt\n3RqxgNG+\n+\nend\n".to_owned(),
                if ahead.is_empty() {
                    vec!["uuencoded-file"]
                } else {
                    vec![]
                },
            ),
        ] {
            let record = scanned(&made, format!("{ahead}{text}").as_bytes(), &[]);
            assert_eq!(
                named_in(&record),
                named,
                "{REQUIREMENT}: {case} after {ahead:?}: {record}"
            );
        }
    }
}

fn texts_whose_data_is_partly_out_of_every_block() -> Vec<(&'static str, String)> {
    let text = |block: Vec<u8>| String::from_utf8(block).unwrap();
    let small = text(uuencoded("a", &words(3)));
    let hidden = text(uuencoded("b", &words(20)));
    let (_, lines) = hidden.split_once('\n').unwrap();
    let in_base64 = text(in_base64("b", &words(20)));
    let (_, lines_of_base64) = in_base64.split_once('\n').unwrap();
    vec![
        ("lines behind an end line", format!("{small}{lines}")),
        (
            "lines behind an end line with no line of no data",
            format!("{}{lines}", small.replacen("`\nend\n", "end\n", 1)),
        ),
        (
            "a block with words among its lines, behind a whole one and with another mode",
            format!(
                "{small}words\nbegin 6 b\n{}",
                lines.replacen('\n', "\nwords, words\n", 2)
            ),
        ),
        (
            "a block of short lines cut by words, behind a whole one",
            format!("{small}words\nbegin 644 b\n#0V%T\n#0V%T\nwords, words\n#0V%T\n`\nend\n"),
        ),
        (
            "a block written as HTML, behind a whole one",
            format!(
                "{small}words\n{}",
                hidden
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            ),
        ),
        (
            "lines behind a zero byte, which makes the text one of UTF-16",
            format!("words\n{small}end\0\n{lines}"),
        ),
        (
            "a block within a text that turns out to be a web page",
            format!(
                "words\n{hidden}{}\nwords <html><body><p>x</p></body></html>\n",
                "w ".repeat(3_000)
            ),
        ),
        (
            "base64 with a line that breaks its groups of four",
            format!(
                "begin-base64 644 b\n{}",
                lines_of_base64.replacen('\n', "\nbegin b\n", 1)
            ),
        ),
        (
            "base64 that goes on behind padding",
            format!(
                "begin-base64 644 b\n{}",
                lines_of_base64.replacen('\n', "\nQQ==\n", 1)
            ),
        ),
        (
            "base64 with padding in a line as long as the others",
            format!("begin-base64 644 b\nQQ=={}", lines_of_base64.split_at(4).1),
        ),
        (
            "a block quoted by more characters than a line is read by",
            format!(
                "{small}{0}begin 644 b\n{0}{1}",
                ">".repeat(1_500),
                full_line_of(&hidden)
            ),
        ),
    ]
}

fn gzipped(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn full_line_of(block: &str) -> &str {
    block.split_inclusive('\n').nth(1).unwrap()
}

#[test]
fn encoded_data_that_no_block_holds_is_named() {
    const REQUIREMENT: &str = "Encoded Data That No Block Holds Is Named";
    let made = databases("uuencoded-left");
    for (case, text) in texts_whose_data_is_partly_out_of_every_block() {
        let record = scanned(&made, text.as_bytes(), &[]);
        assert!(
            named_in(&record).contains(&"uuencoded-file".to_owned()),
            "{REQUIREMENT}: {case}: {record}"
        );
    }
    let whole = String::from_utf8(uuencoded("a", &words(40))).unwrap();
    let packed = gzipped(&words(40));
    let words_between = b"and other words\n".repeat(600);
    for (case, behind) in [
        ("a gzip file", packed.as_slice()),
        ("a page", b"<html><body>words</body></html>\n"),
        ("a document", b"{\\rtf1 words}\n"),
        (
            "bytes behind a long line",
            &[&b"w ".repeat(3_000), &packed[..]].concat(),
        ),
    ] {
        for ahead in ["", "words ahead of the block\n"] {
            let file = [ahead.as_bytes(), whole.as_bytes(), &words_between, behind].concat();
            let record = scanned(&made, &file, &[]);
            assert_eq!(
                named_in(&record),
                ["uuencoded-file"],
                "{REQUIREMENT}: {ahead:?}, a block, words and {case}: {record}"
            );
        }
    }
    a_block_announced_otherwise_in_what_a_block_holds_is_named(&made, REQUIREMENT);
    data_cut_short_in_what_a_block_holds_is_named(&made, REQUIREMENT);
    what_a_message_in_a_block_leaves_is_named(&made, REQUIREMENT);
    for behind in [
        "and other words\n",
        "\0\0\0\0\0\0\u{1a}",
        "\u{c}<a@b.test> wrote: d\u{e9}j\u{e0} vu\n",
        "Regards, A. READER\n-- \n",
        "------------------------------\n    return the_value\nend\n",
        "\nbegin with this\nand end\n",
    ] {
        let record = scanned(&made, format!("{whole}{behind}").as_bytes(), &[]);
        assert_eq!(
            record["verdict"], "clean",
            "{REQUIREMENT}: {behind}: {record}"
        );
    }
}

fn a_message_known_by_its_header(attached: &[u8]) -> Vec<u8> {
    [
        &b"X-Id: 1\nFROM: a\nTO: b\n\n"[..],
        &in_base64("a", attached),
    ]
    .concat()
}

fn a_block_announced_otherwise_in_what_a_block_holds_is_named(
    made: &(ScratchDirectory, CompiledImage),
    requirement: &str,
) {
    let full = String::from_utf8(uuencoded("a", &words(40))).unwrap();
    let short = String::from_utf8(uuencoded("a", b"abc")).unwrap();
    let behind_words = |text: Vec<u8>| [&b"words\n"[..], &text].concat();
    for (inner, is_named) in [
        (full.replacen("begin ", "begin\t", 1), true),
        (full.replacen("begin", "BEGIN", 1), true),
        (short.replacen("begin", "Begin", 1), true),
        (full.replacen("begin 644 a", "begin a.exe", 1), true),
        (full.replacen("begin 644 a", "begin rw- a.exe", 1), true),
        (short, true),
        (full, false),
        (
            "BEGIN TRANSACTION;\nBEGIN WORK\nand end\n".to_owned(),
            false,
        ),
    ] {
        let held = format!("{}{inner}", "words around it\n".repeat(4));
        let in_utf_16: Vec<u8> = "\u{feff}"
            .encode_utf16()
            .chain(held.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        for held in [held.as_bytes(), &in_utf_16] {
            for text in [
                uuencoded("a", held),
                behind_words(uuencoded("a", held)),
                behind_words(in_base64("a", held)),
                a_message_known_by_its_header(held),
                behind_words(in_base64("a", &behind_words(in_base64("a", held)))),
            ] {
                let record = scanned(made, &text, &[]);
                let named: &[&str] = if is_named { &["uuencoded-file"] } else { &[] };
                assert_eq!(named_in(&record), named, "{requirement}: {inner}: {record}");
            }
        }
    }
}

fn what_a_message_in_a_block_leaves_is_named(
    made: &(ScratchDirectory, CompiledImage),
    requirement: &str,
) {
    let header = b"From: a@b.c\nTo: d@e.f\nSubject: s\n\n";
    let block = uuencoded("b", &words(40));
    let written_as_html = String::from_utf8(block.clone())
        .unwrap()
        .replace('&', "&amp;")
        .replace('<', "&lt;");
    let encrypted = b"words\n-----BEGIN PGP MESSAGE-----\n\nhQEMA\n-----END PGP MESSAGE-----\n";
    let in_binhex = b"words\n(This file must be converted with BinHex 4.0)\n\n\
        :69paG7wsTq2y3wTMn!MHSD6X0bxghdElhd!N7PGl4pT--aAtSG8K1CydrR-VfANB\n:\n";
    let opened = BinHexFile::holding(&words(20), b"").bytes();
    for (held, named) in [
        ([header, &block[..]].concat(), vec![]),
        (
            [header, &each_line_after("X", &block)[..]].concat(),
            vec!["uuencoded-file"],
        ),
        (
            [header, written_as_html.as_bytes()].concat(),
            vec!["uuencoded-file"],
        ),
        (encrypted.to_vec(), vec!["encrypted-mail-part"]),
        (in_binhex.to_vec(), vec!["binhex-file"]),
        (opened, vec![]),
    ] {
        let record = scanned(made, &a_message_known_by_its_header(&held), &[]);
        assert_eq!(named_in(&record), named, "{requirement}: {record}");
    }
}

fn data_cut_short_in_what_a_block_holds_is_named(
    made: &(ScratchDirectory, CompiledImage),
    requirement: &str,
) {
    let whole = "words\n=ybegin line=128 size=9 name=a\n\u{1}*****\n=yend size=9\n";
    let cut = whole.split("=yend").next().unwrap();
    let record = scanned(made, &uuencoded("a", cut.as_bytes()), &[]);
    assert_eq!(
        named_in(&record),
        ["damaged-structure"],
        "{requirement}: {record}"
    );
}

fn each_reading_of_base64_in_a_message_is_scanned(
    made: &(ScratchDirectory, CompiledImage),
    requirement: &str,
) {
    let whole = String::from_utf8(in_base64("a", &words(40))).unwrap();
    let (first_two_lines, others) = whole.split_at(whole.match_indices('\n').nth(1).unwrap().0 + 1);
    let goes_on = format!("words\n{first_two_lines}QQ==\n{others}");
    for text in [
        a_message_known_by_its_header(goes_on.as_bytes()),
        [&b"words\n"[..], &in_base64("a", goes_on.as_bytes())].concat(),
    ] {
        let found = objects(&made.0, &made.1.image, &text, &[UNPROVED]);
        let readings = found.iter().filter(|object| object["depth"] == 2).count();
        let is_a_message = text.starts_with(b"X-Id");
        assert_eq!(
            readings,
            if is_a_message { 2 } else { 1 },
            "{requirement}: {found:#?}"
        );
    }
}

fn blocks_in_what_a_block_holds_are_scanned(
    made: &(ScratchDirectory, CompiledImage),
    innermost: &[u8],
    requirement: &str,
) {
    let block = uuencoded("a", innermost);
    for held in [
        [&b"<html><body>\n"[..], &block, b"</body></html>\n"].concat(),
        [
            &b"words\n"[..],
            &block,
            b"words <html><body>x</body></html>\n",
        ]
        .concat(),
        [&b"\0\x01\x02\x80\xff\n".repeat(3)[..], &block].concat(),
    ] {
        let text = [&b"words\n"[..], &uuencoded("a", &held)].concat();
        let found = objects(&made.0, &made.1.image, &text, &[UNPROVED]);
        assert!(
            found
                .iter()
                .any(|object| object["sha256"] == sha256(innermost)),
            "{requirement}: {found:#?}"
        );
    }
    for attached in [
        [&b"MZ\0\x01\n"[..], &block].concat(),
        each_line_after("X", &block),
        [b"\x01\x02\n", &block[..]].concat(),
        [&b"BEGIN"[..], &block[5..]].concat(),
        [
            b"<html><body><pre>\n",
            &block[..],
            b"</pre></body></html>\n",
        ]
        .concat(),
        [
            &b"\0\x01\x02\x80\xff\n".repeat(3),
            &b"BEGIN"[..],
            &block[5..],
        ]
        .concat(),
    ] {
        let message = a_message_known_by_its_header(&attached);
        let found = objects(&made.0, &made.1.image, &message, &[UNPROVED]);
        assert!(
            found
                .iter()
                .any(|object| object["sha256"] == sha256(innermost)),
            "{requirement}: {found:#?}"
        );
    }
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
    for (lines_ahead, is_named) in [("", false), ("\n", true)] {
        let header = [
            lines_ahead.as_bytes(),
            b"X-Id: \x81a\nFROM: a\nTO: b\n\n",
            lines_ahead.as_bytes(),
        ]
        .concat();
        let block = String::from_utf8(in_base64("a", &innermost)).unwrap();
        let wide = format!("\n{block}")
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<u8>>();
        assert!(header.len().is_multiple_of(2), "{REQUIREMENT}");
        let text = [header, wide].concat();
        let record = scanned(&made, &text, &[]);
        assert_eq!(
            named_in(&record).contains(&"uuencoded-file".to_owned()),
            is_named,
            "{REQUIREMENT}: {record}"
        );
        let found = objects(&made.0, &made.1.image, &text, &[UNPROVED]);
        assert!(
            is_named
                || found
                    .iter()
                    .any(|object| object["sha256"] == sha256(&innermost)),
            "{REQUIREMENT}: {found:#?}"
        );
    }
    each_reading_of_base64_in_a_message_is_scanned(&made, REQUIREMENT);
    blocks_in_what_a_block_holds_are_scanned(&made, &innermost, REQUIREMENT);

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
fn encoded_blocks_a_limit_leaves_out_are_named() {
    const REQUIREMENT: &str = "Encoded Blocks A Limit Leaves Out Are Named";
    let made = databases("uuencoded-limits");
    let many = (0..BLOCKS_PAST_THE_EXTRA_OBJECTS_ALLOWED)
        .flat_map(|at| uuencoded("a", &words(at + 5)))
        .collect::<Vec<u8>>();
    let nested = (0..5).fold(words(5), |inner, _| uuencoded("a", &inner));
    let large_in_base64 = in_base64("a", &in_base64("a", &words(20_000)));
    for (case, text, setting, limit) in [
        (
            "many blocks",
            &many,
            "--limits.extra-content-objects=10",
            "extra-content-objects",
        ),
        ("nested", &nested, "--limits.depth=3", "depth"),
        (
            "nested in base64, too large to hold",
            &large_in_base64,
            "--memory.extra-content=256KiB",
            "extra-content",
        ),
    ] {
        let record = scanned(&made, text, &[setting]);
        assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {case}");
        let mut named = named_in(&record);
        named.dedup();
        assert_eq!(named, [limit], "{REQUIREMENT}: {case}: {record}");
        let unlimited = scanned(&made, text, &[]);
        assert_eq!(
            unlimited["verdict"], "clean",
            "{REQUIREMENT}: {case}: {unlimited}"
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
