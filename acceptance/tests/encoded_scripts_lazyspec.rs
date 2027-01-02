#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::encoded_script::{
    END, Filler, MARK, Piece, characters_of, encoded_script, encoded_script_of,
    encoded_script_read_two_ways, encoded_script_stating, encoded_script_with_an_end_inside,
    in_utf_16,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:23407e5e:SCRENC:CL_TYPE_ANY:CL_TYPE_SCRENC
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
0:0:3c7363726970743e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
";
const BODIES: &str = "Test.Script:0:*:7368656c6c2e52756e202261\n";
const DETECTED: &str = "Test.Script.UNOFFICIAL";
const SCRIPT: &[u8] = b"Set shell = CreateObject(\"WScript.Shell\")\r\nshell.Run \"a@b\"\t'<%>\r\n";
const UNPROVED: &str = "--unproved-extra-content";
const DAMAGED: &str = "damaged-structure";
const NOT_READ: &str = "encoded-script";
const SWITCHED_OFF: &[u8] = b"OTHER:0x7fbd:\n";

fn databases(test: &str, switches: Option<&[u8]>) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    if let Some(switches) = switches {
        write_file(&databases.join("daily.cfg"), switches).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn holds(found: &[Value], content: &[u8]) -> bool {
    found
        .iter()
        .any(|object| object["sha256"] == sha256(content))
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    left_out: Vec<String>,
}

fn scanned(directory: &Path, image: &Path, contents: &[u8]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let record = native_scan(image, &["--matching.every-match=true"], &input).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named: texts("findings", "limit"),
        left_out: texts("findings", "what"),
    }
}

fn page_of(script: &[u8]) -> Vec<u8> {
    [b"<script>", script, b"</script>"].concat()
}

fn with_line_ends(block: &[u8]) -> Vec<u8> {
    let data_at = MARK.len() + 8;
    let checksum_at = block.len() - 8 - END.len();
    let mut broken = Vec::new();
    for (at, byte) in block.iter().enumerate() {
        let between_characters = (data_at..checksum_at).contains(&at) && block[at - 1] != b'@';
        if between_characters && at % 3 == 0 {
            broken.extend_from_slice(b"\r\n");
        }
        broken.push(*byte);
    }
    broken
}

#[test]
fn an_encoded_script_file_is_scanned_as_a_page_holding_its_decoded_script() {
    const REQUIREMENT: &str =
        "An Encoded Script File Is Scanned As A Page Holding Its Decoded Script";
    let (directory, compiled) = databases("encoded-script-file", None);
    let every_character: Vec<u8> = (1..=0x7f).cycle().take(3 * 64 * 0x7f).collect();
    let two_byte = b"MsgBox \"\x93\xfa\x96\x7b shell.Run \"a".as_slice();
    let long = SCRIPT.repeat(400);

    for (case, file, expected) in [
        ("one block", encoded_script(SCRIPT), page_of(SCRIPT)),
        (
            "broken into lines",
            with_line_ends(&encoded_script(SCRIPT)),
            page_of(SCRIPT),
        ),
        ("longer than a piece", encoded_script(&long), page_of(&long)),
        (
            "every character in every way of writing it",
            encoded_script(&every_character),
            page_of(&every_character),
        ),
        (
            "characters of two bytes",
            encoded_two_byte_text(),
            page_of(two_byte),
        ),
        (
            "text after the block",
            [encoded_script(SCRIPT).as_slice(), b"' more\r\n"].concat(),
            page_of(&[SCRIPT, b"' more\r\n"].concat()),
        ),
        (
            "a block without characters",
            encoded_script(b""),
            page_of(b""),
        ),
    ] {
        let found = objects(&directory, &compiled.image, &file, &[]);
        assert_eq!(found[0]["type"], "CL_TYPE_SCRENC", "{REQUIREMENT}: {case}");
        let children: Vec<&Value> = found
            .iter()
            .filter(|object| object["parent"] == found[0]["id"])
            .collect();
        assert_eq!(children.len(), 1, "{REQUIREMENT}: {case}");
        assert_eq!(children[0]["depth"], 1, "{REQUIREMENT}: {case}");
        assert_eq!(children[0]["type"], "CL_TYPE_HTML", "{REQUIREMENT}: {case}");
        assert_eq!(
            children[0]["sha256"],
            sha256(&expected),
            "{REQUIREMENT}: {case}"
        );
    }

    let raw_bytes_too = objects(
        &directory,
        &compiled.image,
        &encoded_script(SCRIPT),
        &[UNPROVED],
    );
    assert!(
        raw_bytes_too
            .iter()
            .any(|object| detections(object) == [DETECTED]),
        "{REQUIREMENT}"
    );
}

fn encoded_two_byte_text() -> Vec<u8> {
    let before = b"MsgBox \"";
    let one_byte = [before.as_slice(), b" shell.Run \"a"].concat();
    let encoded = encoded_script_stating(&one_byte, characters_of(&one_byte) + 2);
    let (start, rest) = encoded.split_at(MARK.len() + 8 + before.len());
    [start, b"\x93\xfa\x96\x7b", rest].concat()
}

#[test]
fn each_encoded_block_wherever_it_stands_is_scanned_as_its_script_alone_in_native_mode_as_extra_content()
 {
    const REQUIREMENT: &str = "Each Encoded Block, Wherever It Stands, Is Scanned As Its Script Alone In Native Mode As Extra Content";
    let (directory, compiled) = databases("encoded-blocks", None);
    let block = encoded_script(SCRIPT);
    let second = b"WScript.Echo \"another one\"\r\n".as_slice();
    let both = |before: &[u8], between: &[u8], after: &[u8]| {
        [before, &block, between, &encoded_script(second), after].concat()
    };
    let far = b"' a line of a long script\r\n".repeat(3_000);
    let little = |text: &[u8]| in_utf_16(text, u16::to_le_bytes);
    let big = |text: &[u8]| in_utf_16(text, u16::to_be_bytes);
    let in_western_letters = b"MsgBox \"\xe9t\xe9\" : shell.Run \"a\"".as_slice();

    for (case, file, expected) in [
        ("a file", both(b"", b"\r\n", b""), vec![SCRIPT, second]),
        (
            "a script",
            both(b"'**Start Encode**", b"\r\nx = 1\r\n", b"\r\n"),
            vec![SCRIPT, second],
        ),
        (
            "far into a script",
            both(&far, &far, &far),
            vec![SCRIPT, second],
        ),
        (
            "a page",
            both(
                b"<html><script type=\"text/vbscript.encode\">",
                b"</script><script>",
                b"</script></html>",
            ),
            vec![SCRIPT, second],
        ),
        (
            "an ASP page",
            both(
                b"<html><%@ LANGUAGE = VBScript.Encode %><% ",
                b" %><b>text</b><% ",
                b" %></html>",
            ),
            vec![SCRIPT, second],
        ),
        (
            "a WSF file",
            both(
                b"<?xml version=\"1.0\"?><package><job><script language=\"VBScript.Encode\">\r\n",
                b"</script></job><job><script language=\"VBScript.Encode\">",
                b"</script></job></package>",
            ),
            vec![SCRIPT, second],
        ),
        (
            "UTF-16, low byte first",
            [
                b"\xff\xfe".as_slice(),
                &little(&both(b"' ", b"\r\n", b"\r\n")),
            ]
            .concat(),
            vec![SCRIPT, second],
        ),
        (
            "UTF-16, high byte first",
            [b"\xfe\xff".as_slice(), &big(&both(b"' ", b"\r\n", b"\r\n"))].concat(),
            vec![SCRIPT, second],
        ),
        (
            "letters of a one-byte code page",
            [b"' ".as_slice(), &encoded_script(in_western_letters)].concat(),
            vec![in_western_letters],
        ),
        (
            "characters of two bytes",
            [b"' ".as_slice(), &encoded_two_byte_text()].concat(),
            vec![b"MsgBox \"\x93\xfa\x96\x7b shell.Run \"a"],
        ),
        (
            "a block in a block",
            [b"' ".as_slice(), &encoded_script(&block)].concat(),
            vec![&block, SCRIPT],
        ),
    ] {
        let proved = objects(&directory, &compiled.image, &file, &[]);
        let every = objects(&directory, &compiled.image, &file, &[UNPROVED]);
        for content in expected {
            assert!(!holds(&proved, content), "{REQUIREMENT}: {case}");
            assert!(holds(&every, content), "{REQUIREMENT}: {case}");
        }
        detected(&directory, &compiled.image, &file, case);
    }

    blocks_read_two_ways_are_scanned_as_both(REQUIREMENT, &directory, &compiled.image);
    characters_are_split_as_each_encoding_splits_them(REQUIREMENT, &directory, &compiled.image);
    every_encoding_that_ends_a_block_as_it_states_gives_its_script(
        REQUIREMENT,
        &directory,
        &compiled.image,
    );
}

fn in_texts(block: &[u8]) -> [Vec<u8>; 4] {
    let xml = b"<?xml version=\"1.0\"?><job><script><![CDATA[".as_slice();
    [
        block.to_vec(),
        [b"' ", block].concat(),
        [&encoded_script(b"x = 1"), b"\r\n".as_slice(), block].concat(),
        [xml, block, b"]]></script></job>"].concat(),
    ]
}

fn in_pages(block: &[u8]) -> [Vec<u8>; 2] {
    let tag = b"<html><script language=jscript.encode>".as_slice();
    [
        [tag, block, b"</script></html>"].concat(),
        [b"<html><p>a</p>", block, b"</html>"].concat(),
    ]
}

fn in_each_place(block: &[u8]) -> Vec<Vec<u8>> {
    [in_texts(block).to_vec(), in_pages(block).to_vec()].concat()
}

fn characters_are_split_as_each_encoding_splits_them(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    for (encoding, characters, counted) in [
        ("code page 932", b"\x93\xfa\xb1\x83\x40".as_slice(), 3),
        ("code page 936", b"\xd6\xd0\x81\x40", 2),
        ("code page 1361", b"\xd0\x65\x8b\x69", 2),
        ("the sign of the euro in code page 936", b"\x80\xd6\xd0", 2),
        ("UTF-8", "é日𝄞".as_bytes(), 4),
        ("GB 18030", b"\x81\x30\xd3\x30\xd6\xd0", 2),
        ("EUC-JP", b"\x8f\xb0\xa1\xc6\xfc\x8e\xb1", 3),
    ] {
        let block = encoded_script_of(&[
            Piece::Encoded(b"MsgBox \""),
            Piece::Kept {
                bytes: characters,
                counted,
            },
            Piece::Encoded(SCRIPT),
        ]);
        let script = [b"MsgBox \"", characters, SCRIPT].concat();
        for file in in_each_place(&block) {
            let every = objects(directory, image, &file, &[UNPROVED]);
            assert!(holds(&every, &script), "{requirement}: {encoding}");
            let found = detected(directory, image, &file, encoding);
            assert_eq!(found.limits_named, Vec::<String>::new(), "{encoding}");
        }
    }
}

fn every_encoding_that_ends_a_block_as_it_states_gives_its_script(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let one_byte_letters = [
        Piece::Kept {
            bytes: b"\xb1",
            counted: 1,
        },
        Piece::Encoded(b"a"),
    ]
    .repeat(13);
    let filler = |bytes, inside, last| Filler {
        bytes,
        counted_up_to_the_end_inside: inside,
        counted_up_to_the_last_end: last,
    };
    for (case, before, filler) in [
        (
            "one byte, then code page 932",
            one_byte_letters.as_slice(),
            filler(b"\x81\x81", 2, 1),
        ),
        ("one byte, then UTF-8", &[], filler("あ".as_bytes(), 3, 1)),
        (
            "two bytes, then UTF-8",
            &[],
            filler("ああ".as_bytes(), 3, 2),
        ),
        (
            "two bytes, then GB 18030",
            &[],
            filler(b"\x81\x30\x81\x30", 2, 1),
        ),
    ] {
        let block = encoded_script_with_an_end_inside(before, &filler, SCRIPT);
        for file in in_each_place(&block) {
            let found = scanned(directory, image, &file);
            assert_eq!(found.detections, [DETECTED], "{requirement}: {case}");
        }
    }
}

fn blocks_read_two_ways_are_scanned_as_both(requirement: &str, directory: &Path, image: &Path) {
    let second = b"WScript.Echo \"another one\"\r\n".as_slice();
    let two_ways = encoded_script_read_two_ways(b"x = 1 '", &[SCRIPT, b" "].concat());
    for (case, before) in [
        ("in a text", b"' ".to_vec()),
        ("in a page", b"<html><script>".to_vec()),
        ("behind a block", encoded_script(b"x = 1")),
    ] {
        let follows = encoded_script(second);
        let file = [&before, &two_ways, b"\r\n".as_slice(), &follows].concat();
        detected(directory, image, &file, case);
        let every = objects(directory, image, &file, &[UNPROVED]);
        assert!(holds(&every, second), "{requirement}: {case}");
    }
}

type Wrap = fn(&[u8], usize) -> Vec<u8>;

#[test]
fn a_script_inside_many_encoded_blocks_is_decoded_once_from_each_of_them() {
    const DEPTH: usize = 12;
    let (directory, compiled) = databases("encoded-blocks-in-blocks", None);
    let wrapped: [(&str, Wrap); 4] = [
        ("blocks alone", |inside, _| encoded_script(inside)),
        ("blocks in texts", |inside, _| {
            [b"' ".as_slice(), &encoded_script(inside)].concat()
        }),
        ("blocks alone, in texts and in pages", |inside, level| {
            let before: &[u8] = [
                b"".as_slice(),
                b"' ",
                b"<html><script language=jscript.encode>",
                b"<html><%@ language=jscript.encode %>",
            ][level % 4];
            [before, &encoded_script(inside)].concat()
        }),
        ("blocks read two ways", |inside, _| {
            encoded_script_read_two_ways(inside, b"")
        }),
    ];
    for (case, wrap) in wrapped {
        let innermost = SCRIPT.to_vec();
        let file = (0..DEPTH).fold(innermost, |inside, level| wrap(&inside, level));
        let every = objects(&directory, &compiled.image, &file, &[UNPROVED]);
        let times_scanned = every
            .iter()
            .filter(|object| object["sha256"] == sha256(SCRIPT))
            .count();
        assert!(times_scanned <= 2, "{case}: {times_scanned} times");
        assert!(every.len() <= 12 * DEPTH, "{case}: {} objects", every.len());
        let native = scanned(&directory, &compiled.image, &file);
        assert!(native.detections.contains(&DETECTED.to_owned()), "{case}");
    }
}

#[test]
fn an_encoded_block_that_is_not_as_its_format_defines_is_named_as_damaged() {
    const REQUIREMENT: &str =
        "An Encoded Block That Is Not As Its Format Defines Is Named As Damaged";
    let (directory, compiled) = databases("encoded-damage", None);
    let block = encoded_script(SCRIPT);
    let length = characters_of(SCRIPT);
    let checksum_at = block.len() - 8 - END.len();
    let mut wrong_checksum = block.clone();
    wrong_checksum[checksum_at..checksum_at + 6].copy_from_slice(b"AAAAAA");
    let mut foreign_character = block.clone();
    foreign_character[checksum_at - 3] = b'<';
    let wide = |text: &[u8]| {
        [
            b"\xff\xfe".as_slice(),
            &in_utf_16(b"' ", u16::to_le_bytes),
            &in_utf_16(text, u16::to_le_bytes),
        ]
        .concat()
    };

    for (case, damaged) in [
        ("cut in its characters", block[..checksum_at].to_vec()),
        ("cut in its end", block[..block.len() - 2].to_vec()),
        (
            "a length one too small",
            encoded_script_stating(SCRIPT, length - 1),
        ),
        (
            "a length one too large",
            encoded_script_stating(SCRIPT, length + 1),
        ),
        ("a length of nothing", encoded_script_stating(SCRIPT, 0)),
        (
            "the largest length",
            encoded_script_stating(SCRIPT, u32::MAX),
        ),
        ("a character that is not encoded", foreign_character),
        (
            "broken off by another block",
            [&block[..checksum_at], &encoded_script(b"x = 1")].concat(),
        ),
    ] {
        for (held, file) in [
            ("alone", damaged.clone()),
            ("in a text", [b"' ".as_slice(), &damaged].concat()),
            ("in UTF-16", wide(&damaged)),
            (
                "in a page",
                [b"<html><script>".as_slice(), &damaged, b"</script>"].concat(),
            ),
        ] {
            let found = scanned(&directory, &compiled.image, &file);
            assert_eq!(
                found.limits_named,
                [DAMAGED],
                "{REQUIREMENT}: {case}, {held}"
            );
            assert_eq!(
                found.detections,
                [DETECTED],
                "{REQUIREMENT}: {case}, {held}"
            );
        }
    }

    for (case, file, limits) in [
        ("a wrong checksum", wrong_checksum, vec![]),
        (
            "no length",
            b"#@~^ is how one starts".to_vec(),
            vec![DAMAGED],
        ),
        (
            "a mark in a text",
            b"The mark is #@~^, then a length.".to_vec(),
            vec![],
        ),
        (
            "a mark in a page",
            b"<html>The mark is #@~^AAAA, then more.</html>".to_vec(),
            vec![],
        ),
    ] {
        let found = scanned(&directory, &compiled.image, &file);
        assert_eq!(found.limits_named, limits, "{REQUIREMENT}: {case}");
        assert_eq!(
            found.verdict == "incomplete",
            !limits.is_empty(),
            "{REQUIREMENT}: {case}"
        );
    }
}

type Around = fn(&[u8]) -> Vec<u8>;

#[test]
fn a_text_is_read_only_where_each_of_its_encoded_blocks_is_plain_whole_and_scanned() {
    const REQUIREMENT: &str =
        "A Text Is Read Only Where Each Of Its Encoded Blocks Is Plain, Whole And Scanned";
    let (directory, compiled) = databases("encoded-plain", None);
    let harmless = b"MsgBox \"a@b\"\t'<%>\r\n~\x7f".as_slice();
    let plain = encoded_script(harmless);
    let checked = |file: &[u8], left_out: &[&str], case: &str| {
        let found = scanned(&directory, &compiled.image, file);
        assert_eq!(found.left_out, left_out, "{REQUIREMENT}: {case}");
        assert_eq!(
            found.verdict == "clean",
            left_out.is_empty(),
            "{REQUIREMENT}: {case}"
        );
    };
    let little = |text: &[u8]| {
        let wide = in_utf_16(&[b"' ", text].concat(), u16::to_le_bytes);
        [b"\xff\xfe".as_slice(), &wide].concat()
    };
    let around: [(&str, Around); 2] = [
        ("one", <[u8]>::to_vec),
        ("among plain ones", |block| {
            let plain = encoded_script(b"x = 1");
            [&plain, b"\r\n".as_slice(), block, b"\r\n", &plain].concat()
        }),
    ];

    for file in in_each_place(&plain) {
        checked(&file, &[], "plain");
    }
    checked(&little(&plain), &[], "plain in UTF-16");
    for (case, script) in [
        (
            "a letter of a one-byte code page",
            b"' \xe9\r\nx = 1".as_slice(),
        ),
        ("a character in UTF-8", "' 日\r\nx = 1".as_bytes()),
        ("an escape character", b"' \x1b$B\r\nx = 1"),
        ("a shift to other characters", b"' \x0e\x0f\r\nx = 1"),
        ("a byte of zero", b"' \0\r\nx = 1"),
        ("a form feed", b"' \x0c\r\nx = 1"),
    ] {
        let block = encoded_script(script);
        for (how_many, around) in around {
            let case = format!("{case}, {how_many}");
            for file in in_texts(&around(&block)) {
                checked(&file, &[NOT_READ], &case);
            }
            checked(&little(&around(&block)), &[NOT_READ], &case);
            for file in in_pages(&around(&block)) {
                checked(&file, &[], &case);
            }
        }
    }
    checked(
        &[b"\xff\xfe' \0".as_slice(), &with_a_wide_character()].concat(),
        &[NOT_READ],
        "a wide character in UTF-16",
    );
    for file in in_texts(&with_line_ends(&plain)) {
        checked(&file, &[NOT_READ], "line ends between the characters");
    }
    inside_the_script_of_another_block(REQUIREMENT, &checked);
    scripts_left_out_by_a_limit(REQUIREMENT, &directory, &compiled.image, &plain);
}

fn with_a_wide_character() -> Vec<u8> {
    let block = in_utf_16(&encoded_script(b"' ?"), u16::to_le_bytes);
    let last = block.len() - 2 * (8 + END.len()) - 2;
    [&block[..last], b"\xe5\x65", &block[last + 2..]].concat()
}

fn inside_the_script_of_another_block(requirement: &str, checked: &dyn Fn(&[u8], &[&str], &str)) {
    let plain = encoded_script(b"MsgBox 1");
    let other = encoded_script(b"' \x1b$B\r\nx = 1");
    for (case, inside, left_out) in [
        ("a plain block", plain, [].as_slice()),
        ("another block", other, &[NOT_READ]),
    ] {
        for held in in_each_place(&inside) {
            let block = encoded_script(&held);
            for file in in_each_place(&block) {
                checked(&file, left_out, &format!("{requirement}: {case}"));
            }
        }
    }
}

fn scripts_left_out_by_a_limit(requirement: &str, directory: &Path, image: &Path, block: &[u8]) {
    let input = directory.join("limited");
    for (option, files) in [
        ("--limits.extra-content-objects=0", in_texts(block).to_vec()),
        ("--memory.extra-content=0B", in_texts(block).to_vec()),
        ("--limits.extra-content-work=0ms", vec![block.to_vec()]),
    ] {
        for file in files {
            write_file(&input, &file).unwrap();
            let record = native_scan(image, &[option], &input).unwrap();
            let named = record["findings"].as_array().unwrap();
            assert!(
                named.iter().any(|finding| finding["what"] == NOT_READ),
                "{requirement}: {option}: {named:?}"
            );
        }
    }
}

#[test]
fn encoded_scripts_are_named_as_not_scanned_where_the_databases_switch_their_decoding_off() {
    const REQUIREMENT: &str =
        "Encoded Scripts Are Named As Not Scanned Where The Databases Switch Their Decoding Off";
    let (directory, compiled) = databases("encoded-switched-off", Some(SWITCHED_OFF));
    let block = encoded_script(SCRIPT);
    for file in [block.clone(), [b"' ".as_slice(), &block].concat()] {
        let found = objects(&directory, &compiled.image, &file, &[UNPROVED]);
        assert_eq!(found.len(), 1, "{REQUIREMENT}");
        let native = scanned(&directory, &compiled.image, &file);
        assert_eq!(native.left_out, ["encoded-script"], "{REQUIREMENT}");
        assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}");
    }
    for before in [
        b"<html><script>".as_slice(),
        b"<html><script language=jscript.encode>",
        b"<html>",
    ] {
        let page = [before, &block, b"</script></html>"].concat();
        let native = scanned(&directory, &compiled.image, &page);
        assert_eq!(native.left_out, ["encoded-script"], "{REQUIREMENT}");
    }
    let without_a_block = scanned(&directory, &compiled.image, b"<html><script>x = 1</script>");
    assert_eq!(without_a_block.verdict, "clean", "{REQUIREMENT}");
}

fn detected(directory: &Path, image: &Path, file: &[u8], case: &str) -> Scanned {
    let native = scanned(directory, image, file);
    assert!(native.detections.contains(&DETECTED.to_owned()), "{case}");
    native
}
