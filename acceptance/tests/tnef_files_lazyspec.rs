#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

use std::path::Path;

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::tnef_file::{
    ATTACHMENT, ATTRIBUTE_HEADER_BYTES, BINARY_VALUE, BODY, CHECKSUM_BYTES, DATA, EMBEDDED_MESSAGE,
    HEADER_BYTES, MANY_VALUES, MESSAGE, OBJECT_VALUE, TEXT_VALUE, WIDE_TEXT_VALUE,
    attachment_properties, attribute, checksum_of, data, message_properties, message_text,
    number_property, packed_rich_text, property, property_list, property_named, recipients,
    rendering, rich_text_property, rich_text_value, stored_rich_text, title, tnef_file, version,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use base64ct::{Base64, Encoding as _};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:789f3e22:TNEF:CL_TYPE_ANY:CL_TYPE_TNEF
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:46726f6d3a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const UNPROVED: &str = "--unproved-extra-content";
const DAMAGED: &str = "damaged-structure";
const PR_BODY: u16 = 0x1000;
const PR_HTML: u16 = 0x1013;
const PR_ATTACH_DATA: u16 = 0x3701;
const PR_DISPLAY_NAME: u16 = 0x3001;
const RENDERING_OF_ATTACHED_DATA: &[u8] = &[1, 0, 0xff, 0xff, 0xff, 0xff, 32, 0, 32, 0, 0, 0, 0, 0];
const RENDERING_OF_A_MACINTOSH_FILE: &[u8] =
    &[1, 0, 0xff, 0xff, 0xff, 0xff, 32, 0, 32, 0, 1, 0, 0, 0];
const TNEF_SWITCHED_OFF: &[u8] = b"MAIL:0x1:\n";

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

fn contents_reported(found: &[Value]) -> Vec<String> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    left_out: Vec<String>,
    findings: usize,
}

fn scanned(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--matching.every-match=true"];
    all.extend_from_slice(settings);
    let record = native_scan(image, &all, &input).unwrap();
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
        findings: record["findings"].as_array().map_or(0, Vec::len),
    }
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn each_sha256(contents: &[&[u8]]) -> Vec<String> {
    contents.iter().map(|content| sha256(content)).collect()
}

fn long_text(body: &[u8]) -> Vec<u8> {
    let mut text = b"{\\rtf1\\ansi ".to_vec();
    for line in 0..700 {
        text.extend_from_slice(format!("line {line} of a message, words and words\n").as_bytes());
    }
    text.extend_from_slice(body);
    text
}

fn cut_by(file: &[u8], bytes: usize) -> Vec<u8> {
    file[..file.len() - bytes].to_vec()
}

fn with_a_wrong_checksum(mut attribute: Vec<u8>) -> Vec<u8> {
    let last = attribute.len() - 1;
    attribute[last] ^= 1;
    attribute
}

fn macintosh_file(data: &[u8], resources: &[u8]) -> Vec<u8> {
    let mut file = vec![0; 128];
    file[1] = 5;
    file[2..7].copy_from_slice(b"a.bin");
    file[83..87].copy_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
    file[87..91].copy_from_slice(&u32::try_from(resources.len()).unwrap().to_be_bytes());
    for fork in [data, resources] {
        file.extend_from_slice(fork);
        file.resize(file.len().next_multiple_of(128), 0);
    }
    file
}

fn with_data_length(mut file: Vec<u8>, length: u32) -> Vec<u8> {
    file[83..87].copy_from_slice(&length.to_be_bytes());
    file
}

fn macintosh_attachment(file: &[u8]) -> Vec<u8> {
    tnef_file(&[
        attribute(ATTACHMENT, 0x9002, 6, RENDERING_OF_A_MACINTOSH_FILE),
        title(b"a.bin"),
        data(file),
    ])
}

fn only_property(property: Vec<u8>) -> Vec<u8> {
    tnef_file(&[version(), message_properties(&property_list(&[property]))])
}

#[test]
fn the_files_attached_in_a_tnef_file_are_each_scanned_as_one_object() {
    const REQUIREMENT: &str = "The Files Attached In A TNEF File Are Each Scanned As One Object";
    let (directory, compiled) = databases("tnef-attached", None);
    let member = b"a first MEMBERBODY\n".as_slice();
    let second = b"and a second file\n".as_slice();
    let joined = [member, second].concat();
    let cut_in_the_second = cut_by(
        &tnef_file(&[title(b"a"), data(member), title(b"b"), data(second)]),
        CHECKSUM_BYTES + 1,
    );

    for (case, file, expected) in [
        (
            "one",
            tnef_file(&[version(), rendering(), title(b"a.txt"), data(member)]),
            vec![member],
        ),
        (
            "an attribute of the message between",
            tnef_file(&[
                title(b"a"),
                data(member),
                version(),
                title(b"b"),
                data(second),
            ]),
            vec![member, second],
        ),
        (
            "nothing of the message between",
            tnef_file(&[
                title(b"a"),
                data(member),
                rendering(),
                title(b"b"),
                data(second),
            ]),
            vec![&joined],
        ),
        (
            "no title and nothing after",
            tnef_file(&[version(), data(member)]),
            vec![member],
        ),
        (
            "no title and then the message",
            tnef_file(&[data(member), version(), title(b"b"), data(second)]),
            vec![second],
        ),
        (
            "an unknown level",
            tnef_file(&[title(b"a"), data(member), attribute(3, DATA, 6, second)]),
            vec![],
        ),
        ("a value cut short", cut_in_the_second, vec![]),
        (
            "a level of zero",
            tnef_file(&[title(b"a"), data(member), vec![0], data(second)]),
            vec![member],
        ),
        (
            "a wrong checksum",
            tnef_file(&[title(b"a"), with_a_wrong_checksum(data(member))]),
            vec![member],
        ),
        (
            "a body",
            tnef_file(&[version(), message_text(BODY, member)]),
            vec![],
        ),
        (
            "an attribute without a value, after which the file ends",
            tnef_file(&[
                title(b"a.txt"),
                data(member),
                attribute(ATTACHMENT, 0x8011, 6, &[]),
                data(second),
            ]),
            vec![member],
        ),
        (
            "an attribute of a length below zero",
            [
                tnef_file(&[title(b"a.txt"), data(member)]).as_slice(),
                &[ATTACHMENT, 0x11, 0x80, 6, 0, 0, 0, 0, 0x80],
            ]
            .concat(),
            vec![],
        ),
    ] {
        let found = objects(&directory, &compiled.image, &file, &[]);
        assert_eq!(found[0]["type"], "CL_TYPE_TNEF", "{REQUIREMENT}: {case}");
        assert_eq!(
            contents_reported(&found),
            each_sha256(&expected),
            "{REQUIREMENT}: {case}"
        );
        for object in &found[1..] {
            assert_eq!(object["depth"], 1, "{REQUIREMENT}: {case}");
            assert_eq!(
                object["type"], "CL_TYPE_TEXT_ASCII",
                "{REQUIREMENT}: {case}"
            );
            let names = detections(object);
            assert_eq!(
                names == [MEMBER],
                object["sha256"] != sha256(second),
                "{REQUIREMENT}: {case}: {names:?}"
            );
        }
    }
}

#[test]
fn everything_else_in_a_tnef_file_is_scanned_in_native_mode_as_extra_content() {
    const REQUIREMENT: &str =
        "Everything Else In A TNEF File Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("tnef-else", None);
    let member = b"a first MEMBERBODY\n".as_slice();
    let second = b"and a second file\n".as_slice();
    let joined = [member, second].concat();
    let text = long_text(member);
    let wide: Vec<u8> = "a name\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let embedded = tnef_file(&[version(), message_text(BODY, member)]);
    let document = ole2_document(&[Node::stream("Contents", member)]);
    let embedded_as = |identifier: &[u8], object: &[u8]| {
        tnef_file(&[
            rendering(),
            attachment_properties(&property_list(&[property(
                OBJECT_VALUE,
                PR_ATTACH_DATA,
                &[&[identifier, object].concat()],
            )])),
        ])
    };
    let mut document_identifier = EMBEDDED_MESSAGE;
    document_identifier[..4].copy_from_slice(&[0x0b, 0, 0, 0]);

    let mut stream_identifier = EMBEDDED_MESSAGE;
    stream_identifier[..4].copy_from_slice(&[0x0c, 0, 0, 0]);
    let packed_message = only_property(rich_text_property(&packed_rich_text(&text)));
    let macintosh = macintosh_file(&packed_message, second);
    let numbers = [
        [0x40, 0, 0x39, 0].as_slice(),
        &[7; 8],
        &[0x48, 0, 0x40, 0],
        &[7; 16],
        &[2, 0x10, 0x41, 0],
        &[3, 0, 0, 0],
        b"MEMBERBODY..",
    ];

    for (case, file, proved, every) in [
        (
            "joined attachments",
            tnef_file(&[title(b"n.txt"), data(member), data(second)]),
            vec![joined.as_slice()],
            vec![joined.as_slice(), b"n.txt\0", member, second],
        ),
        (
            "an attachment without a title",
            tnef_file(&[data(member), version()]),
            vec![],
            vec![member],
        ),
        (
            "a body",
            tnef_file(&[version(), message_text(BODY, member)]),
            vec![],
            vec![member],
        ),
        (
            "properties",
            tnef_file(&[message_properties(&property_list(&[
                number_property(0x0e07, 1),
                property(TEXT_VALUE, PR_BODY, &[member]),
                property(BINARY_VALUE, PR_HTML, &[second]),
                property(
                    BINARY_VALUE | MANY_VALUES,
                    0x6001,
                    &[b"one of two", b"two of two"],
                ),
                property_named(TEXT_VALUE, &wide, b"a named value"),
            ]))]),
            vec![],
            vec![
                member,
                second,
                b"one of two",
                b"two of two",
                &wide,
                b"a named value",
            ],
        ),
        (
            "properties of a fixed size before a text",
            tnef_file(&[message_properties(
                &[
                    [4, 0, 0, 0].as_slice(),
                    &numbers.concat(),
                    &property(TEXT_VALUE, PR_BODY, &[second]),
                ]
                .concat(),
            )]),
            vec![],
            vec![b"MEMBERBODY..", second],
        ),
        (
            "recipients",
            tnef_file(&[recipients(&[
                property_list(&[property(WIDE_TEXT_VALUE, PR_DISPLAY_NAME, &[&wide])]),
                property_list(&[property(TEXT_VALUE, PR_DISPLAY_NAME, &[member])]),
            ])]),
            vec![],
            vec![&wide, member],
        ),
        (
            "rich text",
            only_property(rich_text_property(&packed_rich_text(&text))),
            vec![],
            vec![&text],
        ),
        (
            "rich text not compressed",
            only_property(rich_text_property(&stored_rich_text(&text))),
            vec![],
            vec![&text],
        ),
        (
            "rich text under the type of a text",
            only_property(property(TEXT_VALUE, 0x1009, &[&packed_rich_text(&text)])),
            vec![],
            vec![&text],
        ),
        (
            "an attached file of a Macintosh",
            tnef_file(&[
                attribute(ATTACHMENT, 0x9002, 6, RENDERING_OF_A_MACINTOSH_FILE),
                title(b"a.bin"),
                data(&macintosh),
            ]),
            vec![&macintosh],
            vec![
                &macintosh,
                RENDERING_OF_A_MACINTOSH_FILE,
                b"a.bin\0",
                &packed_message,
                second,
            ],
        ),
        (
            "an attached file of a Macintosh that is not said to be one",
            tnef_file(&[title(b"a.bin"), data(&macintosh)]),
            vec![&macintosh],
            vec![&macintosh, b"a.bin\0", &packed_message, second],
        ),
        (
            "an embedded message in a stream",
            embedded_as(&stream_identifier, &packed_message),
            vec![],
            vec![RENDERING_OF_ATTACHED_DATA, &packed_message],
        ),
        (
            "an embedded message",
            embedded_as(&EMBEDDED_MESSAGE, &embedded),
            vec![],
            vec![RENDERING_OF_ATTACHED_DATA, &embedded],
        ),
        (
            "an embedded document",
            embedded_as(&document_identifier, &document),
            vec![],
            vec![RENDERING_OF_ATTACHED_DATA, &document],
        ),
    ] {
        let plain = objects(&directory, &compiled.image, &file, &[]);
        let unproved = objects(&directory, &compiled.image, &file, &[UNPROVED]);
        assert_eq!(
            contents_reported(&plain),
            each_sha256(&proved),
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            contents_reported(&unproved),
            each_sha256(&every),
            "{REQUIREMENT}: {case}"
        );
        let native = scanned(&directory, &compiled.image, &file, &[]);
        assert!(
            native.detections.contains(&MEMBER.to_owned()),
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(native.limits_named, [""; 0], "{REQUIREMENT}: {case}");
    }

    let harmless = tnef_file(&[
        version(),
        message_properties(&property_list(&[rich_text_property(&packed_rich_text(
            &long_text(b"nothing"),
        ))])),
    ]);
    let whole = scanned(&directory, &compiled.image, &harmless, &[]);
    assert_eq!(whole.verdict, "clean", "{REQUIREMENT}");
    assert_eq!(whole.findings, 0, "{REQUIREMENT}");
    for (setting, limit) in [
        ("--limits.extra-content-objects=0", "extra-content-objects"),
        ("--memory.extra-content=1KiB", "extra-content"),
        ("--limits.extra-content-work=0ms", "extra-content-work"),
    ] {
        let left_out = scanned(&directory, &compiled.image, &harmless, &[setting]);
        assert_eq!(left_out.verdict, "incomplete", "{REQUIREMENT}: {setting}");
        assert_eq!(left_out.limits_named, [limit], "{REQUIREMENT}: {setting}");
    }
}

#[test]
fn a_tnef_file_that_is_not_as_its_format_defines_is_named_as_damaged() {
    const REQUIREMENT: &str = "A TNEF File That Is Not As Its Format Defines Is Named As Damaged";
    let (directory, compiled) = databases("tnef-damaged", None);
    let member = b"a first MEMBERBODY\n".as_slice();
    let whole = tnef_file(&[version(), title(b"a.txt"), data(member)]);
    let listed = property_list(&[property(TEXT_VALUE, PR_BODY, &[member])]);
    let text = long_text(member);
    let packed = packed_rich_text(&text);
    let mut another_checksum = packed.clone();
    another_checksum[12] ^= 1;
    let mut another_length = packed.clone();
    another_length[4] ^= 1;

    let mut another_stated_length = packed.clone();
    another_stated_length[0] ^= 1;
    let mut stored_with_a_checksum = stored_rich_text(&text);
    stored_with_a_checksum[12] ^= 1;
    let mut stored_of_another_length = stored_rich_text(&text);
    stored_of_another_length[4] ^= 1;
    let mut stored_of_another_stated_length = stored_rich_text(&text);
    stored_of_another_stated_length[0] ^= 1;
    let copying_what_was_never_written = [
        [0x01, 0x80, 0x00].as_slice(),
        b"letters",
        &[0x01, 0x0d, 0x80],
    ]
    .concat();
    let beside_a_body = |attributes: Vec<u8>| tnef_file(&[message_text(BODY, member), attributes]);
    let beside_a_body_the_property =
        |property: Vec<u8>| beside_a_body(message_properties(&property_list(&[property])));

    for (case, file, limits) in [
        ("whole", whole.clone(), vec![]),
        (
            "a line end after",
            [&whole, b"\n".as_slice()].concat(),
            vec![],
        ),
        (
            "a longer line end after",
            [&whole, b"\r\n".as_slice()].concat(),
            vec![],
        ),
        (
            "zeros after",
            [whole.as_slice(), &[0; 5_000]].concat(),
            vec![],
        ),
        (
            "zeros and a line end after",
            [whole.as_slice(), &[0; 5_000], b"\r\n"].concat(),
            vec![],
        ),
        (
            "more than one line end after",
            [&whole, b"\r\n\n".as_slice()].concat(),
            vec![DAMAGED],
        ),
        (
            "zeros and then other bytes after, each a whole piece",
            [whole.as_slice(), &[0; 4_096], &[1; 4_096]].concat(),
            vec![DAMAGED],
        ),
        (
            "a wrong checksum",
            tnef_file(&[title(b"a"), with_a_wrong_checksum(data(member))]),
            vec![DAMAGED],
        ),
        ("a checksum cut short", cut_by(&whole, 1), vec![DAMAGED]),
        (
            "data cut short",
            cut_by(
                &tnef_file(&[title(b"a"), data(&[member, b"cut".as_slice()].concat())]),
                CHECKSUM_BYTES + 1,
            ),
            vec![DAMAGED],
        ),
        (
            "a tag the format does not have",
            tnef_file(&[attribute(MESSAGE, 0x9009, 6, member)]),
            vec![DAMAGED],
        ),
        (
            "a type its tag does not have",
            tnef_file(&[attribute(ATTACHMENT, DATA, 2, member)]),
            vec![DAMAGED],
        ),
        (
            "an attribute of the message at the level of an attachment",
            tnef_file(&[attribute(ATTACHMENT, BODY, 2, member)]),
            vec![DAMAGED],
        ),
        (
            "a list of properties under the tag of code pages",
            tnef_file(&[attribute(MESSAGE, 0x9007, 6, &listed)]),
            vec![DAMAGED],
        ),
        (
            "a list of properties under the tag of a file name",
            tnef_file(&[attribute(ATTACHMENT, 0x9001, 6, &listed)]),
            vec![DAMAGED],
        ),
        (
            "a list of properties under the tag of a rendering",
            tnef_file(&[attribute(ATTACHMENT, 0x9002, 6, &listed)]),
            vec![DAMAGED],
        ),
        (
            "a header cut short",
            [&whole, [MESSAGE].as_slice()].concat(),
            vec![DAMAGED],
        ),
        (
            "an unknown level",
            [
                &whole,
                attribute(ATTACHMENT + 1, DATA, 6, member).as_slice(),
            ]
            .concat(),
            vec![DAMAGED],
        ),
        (
            "bytes after the last property",
            tnef_file(&[message_properties(&[&listed, b"more".as_slice()].concat())]),
            vec![DAMAGED],
        ),
        (
            "fewer properties than counted",
            tnef_file(&[message_properties(&[&[2, 0, 0, 0], &listed[4..]].concat())]),
            vec![DAMAGED],
        ),
        (
            "a type of property the format does not have",
            only_property([&[0x99, 0, 0, 0x10], member].concat()),
            vec![DAMAGED],
        ),
        (
            "a value longer than its attribute",
            tnef_file(&[message_properties(&cut_by(&listed, 2))]),
            vec![DAMAGED],
        ),
        (
            "rich text of another checksum",
            only_property(rich_text_property(&another_checksum)),
            vec![DAMAGED],
        ),
        (
            "rich text of another length",
            only_property(rich_text_property(&another_length)),
            vec![DAMAGED],
        ),
        (
            "rich text of another stated length",
            only_property(rich_text_property(&another_stated_length)),
            vec![DAMAGED],
        ),
        (
            "rich text not compressed with a checksum",
            only_property(rich_text_property(&stored_with_a_checksum)),
            vec![DAMAGED],
        ),
        (
            "rich text not compressed of another length",
            only_property(rich_text_property(&stored_of_another_length)),
            vec![DAMAGED],
        ),
        (
            "rich text not compressed of another stated length",
            only_property(rich_text_property(&stored_of_another_stated_length)),
            vec![DAMAGED],
        ),
        (
            "rich text that copies what was never written",
            beside_a_body_the_property(rich_text_property(&rich_text_value(
                b"LZFu",
                &copying_what_was_never_written,
                9,
                checksum_of(&copying_what_was_never_written),
            ))),
            vec![DAMAGED],
        ),
        (
            "content only after the end of rich text",
            only_property(rich_text_property(
                &[&packed_rich_text(&long_text(b"nothing")), member].concat(),
            )),
            vec![DAMAGED],
        ),
        (
            "rich text shorter than its header",
            beside_a_body_the_property(rich_text_property(b"short")),
            vec!["undecoded-compression"],
        ),
        (
            "two values of a property that holds one",
            beside_a_body_the_property(property(TEXT_VALUE, PR_BODY, &[b"one", b"two"])),
            vec![DAMAGED],
        ),
        (
            "a version of five bytes",
            beside_a_body(attribute(MESSAGE, 0x9006, 8, &[0; 5])),
            vec![DAMAGED],
        ),
        (
            "a date of thirteen bytes",
            beside_a_body(attribute(MESSAGE, 0x8005, 3, &[0; 13])),
            vec![DAMAGED],
        ),
        (
            "an embedded message behind an identifier the format does not have",
            tnef_file(&[attachment_properties(&property_list(&[property(
                OBJECT_VALUE,
                PR_ATTACH_DATA,
                &[&[
                    [9; 16].as_slice(),
                    &only_property(rich_text_property(&packed)),
                ]
                .concat()],
            )]))]),
            vec![DAMAGED],
        ),
        (
            "an attached file said to be of a Macintosh that is not",
            tnef_file(&[
                attribute(ATTACHMENT, 0x9002, 6, RENDERING_OF_A_MACINTOSH_FILE),
                title(b"a.bin"),
                data(member),
            ]),
            vec![DAMAGED],
        ),
        (
            "an attached file of a Macintosh that holds more than its header says",
            macintosh_attachment(&[&macintosh_file(member, b""), member].concat()),
            vec![DAMAGED],
        ),
        (
            "an attached file of a Macintosh whose header says too little",
            macintosh_attachment(&with_data_length(macintosh_file(member, b"resources"), 7)),
            vec![DAMAGED],
        ),
        (
            "rich text cut short",
            only_property(rich_text_property(&cut_by(&packed, 2))),
            vec![DAMAGED],
        ),
        (
            "bytes after the end of rich text",
            only_property(rich_text_property(
                &[&packed, b"some more bytes".as_slice()].concat(),
            )),
            vec![DAMAGED],
        ),
        (
            "rich text compressed in another way",
            only_property(rich_text_property(&rich_text_value(b"LZXX", member, 9, 0))),
            vec!["undecoded-compression"],
        ),
    ] {
        let seen = scanned(&directory, &compiled.image, &file, &[]);
        assert_eq!(seen.limits_named, limits, "{REQUIREMENT}: {case}");
        assert!(
            seen.detections.contains(&MEMBER.to_owned()),
            "{REQUIREMENT}: {case}: {}",
            seen.verdict
        );
    }

    assert_eq!(
        contents_reported(&objects(
            &directory,
            &compiled.image,
            &only_property([&[0x99, 0, 0, 0x10], member].concat()),
            &[UNPROVED],
        )),
        each_sha256(&[member]),
        "{REQUIREMENT}: what cannot be read is scanned once"
    );

    let harmless_file = tnef_file(&[message_text(BODY, b"nothing to find\n")]);
    let harmless_text = b"nothing here\n".as_slice();
    let harmless_list = property_list(&[property(TEXT_VALUE, PR_BODY, &[harmless_text])]);
    let after_the_first = |second: &[u8]| {
        tnef_file(&[
            rendering(),
            title(b"first"),
            data(&harmless_file),
            rendering(),
            title(b"second"),
            data(second),
        ])
    };
    let two_files = after_the_first(harmless_text);
    for (case, file, settings, limits) in [
        (
            "two files, joined by the reference",
            &two_files,
            vec![],
            vec![],
        ),
        (
            "the second is a web page",
            &after_the_first(b"<html><body>hello there</body></html>"),
            vec![],
            vec![],
        ),
        (
            "the second is a sound",
            &after_the_first(b"ID3\x03\0\0\0\0\0\x0a words and words"),
            vec![],
            vec![],
        ),
        (
            "the second is too small to be scanned",
            &after_the_first(b"small"),
            vec![],
            vec![DAMAGED],
        ),
        (
            "the second is left out",
            &two_files,
            vec!["--limits.extra-content-objects=7"],
            vec!["extra-content-objects", DAMAGED],
        ),
        (
            "the first is damaged by itself",
            &tnef_file(&[
                title(b"first"),
                data(&[&harmless_file, harmless_text].concat()),
                data(harmless_text),
            ]),
            vec![],
            vec![DAMAGED],
        ),
        (
            "the file that holds them is damaged as well",
            &tnef_file(&[
                title(b"first"),
                data(&harmless_file),
                data(harmless_text),
                message_properties(&[&harmless_list, b"more".as_slice()].concat()),
            ]),
            vec![],
            vec![DAMAGED],
        ),
    ] {
        let seen = scanned(&directory, &compiled.image, file, &settings);
        assert_eq!(seen.limits_named, limits, "{REQUIREMENT}: {case}");
    }

    let harmless = tnef_file(&[version(), title(b"a.txt"), data(b"nothing to find\n")]);
    let macintosh = macintosh_file(b"nothing to find\n", b"nothing else\n");
    let mut with_a_second_header = macintosh.clone();
    with_a_second_header[121] = 5;
    with_a_second_header.splice(128..128, [b's'; 128]);
    let mut with_a_comment = [macintosh.as_slice(), b"a comment"].concat();
    with_a_comment[100] = 9;
    for (file, verdict) in [
        (harmless.clone(), "clean"),
        (macintosh_attachment(&macintosh), "clean"),
        (macintosh_attachment(&with_a_second_header), "clean"),
        (macintosh_attachment(&with_a_comment), "clean"),
        (macintosh_attachment(b""), "clean"),
        (macintosh_attachment(&cut_by(&macintosh, 115)), "clean"),
        (
            macintosh_attachment(&cut_by(&macintosh_file(b"nothing to find\n", b""), 112)),
            "clean",
        ),
        (
            tnef_file(&[
                attribute(ATTACHMENT, 0x9002, 6, RENDERING_OF_A_MACINTOSH_FILE),
                data(&macintosh),
                attribute(MESSAGE, 0x800d, 4, &[2, 0]),
                data(b"nothing to find\n"),
            ]),
            "clean",
        ),
        (
            tnef_file(&[attribute(MESSAGE, 0x9007, 6, &[0xe4, 4, 0, 0])]),
            "clean",
        ),
        ([&harmless, b"\r\n".as_slice()].concat(), "clean"),
        (
            [&harmless, b"other bytes".as_slice()].concat(),
            "incomplete",
        ),
        (cut_by(&harmless, 1), "incomplete"),
        (
            harmless[..=HEADER_BYTES + ATTRIBUTE_HEADER_BYTES].to_vec(),
            "incomplete",
        ),
    ] {
        let seen = scanned(&directory, &compiled.image, &file, &[]);
        assert_eq!(seen.verdict, verdict, "{REQUIREMENT}: {}", file.len());
    }
}

#[test]
fn a_tnef_file_in_a_mail_is_opened_as_one_given_alone() {
    const REQUIREMENT: &str = "A TNEF File In A Mail Is Opened As One Given Alone";
    let (directory, compiled) = databases("tnef-in-mail", None);
    let file = tnef_file(&[
        version(),
        message_text(BODY, b"the body of a message\n"),
        title(b"a.txt"),
        data(b"a first MEMBERBODY\n"),
    ]);
    for (media_type, name) in [
        ("application/ms-tnef", "winmail.dat"),
        ("application/octet-stream", "notes.bin"),
    ] {
        let mail = format!(
            "From: a@example.com\r\nTo: b@example.com\r\nSubject: hello\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"xx\"\r\n\r\n--xx\r\n\
             Content-Type: text/plain\r\n\r\nhello\r\n--xx\r\n\
             Content-Type: {media_type}; name=\"{name}\"\r\n\
             Content-Disposition: attachment; filename=\"{name}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--xx--\r\n",
            Base64::encode_string(&file)
        );
        let found = objects(&directory, &compiled.image, mail.as_bytes(), &[]);
        let attached = found
            .iter()
            .find(|object| object["sha256"] == sha256(b"a first MEMBERBODY\n"))
            .unwrap();
        let holder = found
            .iter()
            .find(|object| object["id"] == attached["parent"])
            .unwrap();
        assert_eq!(holder["type"], "CL_TYPE_TNEF", "{REQUIREMENT}: {name}");
        assert_eq!(holder["sha256"], sha256(&file), "{REQUIREMENT}: {name}");
        assert_eq!(detections(attached), [MEMBER], "{REQUIREMENT}: {name}");
        let native = scanned(&directory, &compiled.image, mail.as_bytes(), &[]);
        assert!(
            native.detections.contains(&MEMBER.to_owned()),
            "{REQUIREMENT}: {name}"
        );
        assert_eq!(native.findings, 0, "{REQUIREMENT}: {name}");
    }
}

#[test]
fn a_tnef_file_is_named_as_not_scanned_where_the_databases_switch_its_opening_off() {
    const REQUIREMENT: &str =
        "A TNEF File Is Named As Not Scanned Where The Databases Switch Its Opening Off";
    let (directory, compiled) = databases("tnef-switched-off", Some(TNEF_SWITCHED_OFF));
    let file = tnef_file(&[version(), title(b"a.txt"), data(b"a first MEMBERBODY\n")]);
    let found = objects(&directory, &compiled.image, &file, &[]);
    assert_eq!(found.len(), 1, "{REQUIREMENT}");
    let seen = scanned(&directory, &compiled.image, &file, &[]);
    assert_eq!(seen.left_out, ["tnef-file"], "{REQUIREMENT}");
}
