#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::process::Command;

use acceptance::{compile, release_binaries, scratch_directory, write_file};
use serde_json::Value;

const MARK: &str = "MARKED words of a text\n";
const AT_THE_START: &[u8] = b"At.TheStart:0:0:4d41524b4544\n";
const RECORDS: usize = 100;
const DEEPEST: usize = 3;
const PAST_THE_DEEPEST_LEVEL_OPENED: usize = 60;
const MORE_THAN_THE_DEEPEST_LEVEL_IN_A_ROW: usize = 70;
const LINES_OF_A_HEADER_TOO_LONG: usize = 30_000;
const MORE_FIELDS_THAN_ARE_READ: usize = 2_000;
const FIELDS_IN_A_LONG_TEXT: usize = 20_000;
const ATTACHING: &str = "X-Id: 1\nContent-Type: message/rfc822\n\n";

struct Stated {
    name: &'static str,
    fields: &'static str,
}

const fn stated(name: &'static str, fields: &'static str) -> Stated {
    Stated { name, fields }
}

const HEADERS: [Stated; 16] = [
    stated("sender", "FROM: June\nTO: July\n"),
    stated("form", "Content-Type: multipart/form-data\n"),
    stated(
        "form-delimited",
        "Content-Type: multipart/form-data; boundary=x\n",
    ),
    stated(
        "form-empty",
        "Content-Type: multipart/form-data; boundary=\"\"\n",
    ),
    stated(
        "form-dash",
        "Content-Type: multipart/form-data; boundary=-\n",
    ),
    stated("type-of-words", "Content-Type: the type of the message\n"),
    stated("attached", "Content-Type: message/rfc822\n"),
    stated("status", "Content-Type: message/delivery-status\n"),
    stated("request", "Content-Type: message/http\n"),
    stated(
        "encoding-of-words",
        "Content-Transfer-Encoding: base64 or none\n",
    ),
    stated("encoding-unknown", "Content-Transfer-Encoding: chunked\n"),
    stated(
        "encoding-under-a-sender",
        "FROM: a\nTO: b\nContent-Transfer-Encoding: truck\n",
    ),
    stated("base64", "Content-Transfer-Encoding: base64\n"),
    stated("quoted", "Content-Transfer-Encoding: quoted-printable\n"),
    stated("yencode", "Content-Transfer-Encoding: x-yencode\n"),
    stated("binhex", "Content-Transfer-Encoding: x-binhex\n"),
];

fn texts_holding_nothing_encoded() -> Vec<(String, String)> {
    let mut texts = Vec::new();
    for Stated { name, fields } in HEADERS {
        let bodies = [
            ("words", MARK.to_owned()),
            ("underlined", format!("A heading\n---------\n\n{MARK}")),
            ("ruled", format!("--\n\n{MARK}----\n\n{MARK}")),
            ("escaped", format!("{MARK}a=41 and b=42\n")),
            (
                "stated",
                format!("some words\nContent-Transfer-Encoding: quoted-printable\n\n{MARK}"),
            ),
            ("binhex", format!("words of BinHex\n\n{MARK}")),
        ];
        for (body, text) in bodies {
            if name == "quoted" && body == "escaped" {
                continue;
            }
            texts.push((
                format!("{name}-{body}"),
                format!("X-Id: 1\n{fields}\n{text}"),
            ));
        }
        let record = |number| format!("Name: {number}\n{fields}Returns: words\n");
        let records: Vec<String> = (0..RECORDS).map(record).collect();
        texts.push((format!("{name}-records"), records.join("\n")));
    }
    texts
}

fn texts_holding_what_is_encoded() -> Vec<(String, String)> {
    let part = "--b\nContent-Type: application/x-a\n\n";
    [
        (
            "base64",
            "Content-Transfer-Encoding: base64\n\nTUFSS0VEIHdvcmRzCg==\n".to_owned(),
        ),
        (
            "quoted",
            format!(
                "Content-Transfer-Encoding: quoted-printable\n\n=4D{}",
                MARK.trim_start_matches('M')
            ),
        ),
        (
            "uuencoded",
            "FROM: a\nTO: b\n\nbegin 644 a\n-34%22T5$('=O<F1S\"@  \n`\nend\n".to_owned(),
        ),
        (
            "yencoded",
            "Content-Transfer-Encoding: x-yencode\n\nwk|uonwk|uon\n=ybegin line=128 size=12 name=a\nwk|uonwk|uon\n=yend size=12\n".to_owned(),
        ),
        (
            "parts",
            format!("Content-Type: multipart/x; boundary=b\n\n{part}{MARK}--b--\n"),
        ),
    ]
    .map(|(name, text)| (name.to_owned(), format!("X-Id: 1\n{text}")))
    .into()
}

const IN_BASE64: &str = "TUFSS0VEIHdvcmRzIG9mIGEgdGV4dCB0aGF0IGdvZXMgb24K";
const IN_YENC: &str =
    "=ybegin line=128 size=13 name=a\nwk|uonJ\u{a1}\u{99}\u{9c}\u{8e}\u{9d}4\n=yend size=13\n";

const NAMES_OF_BASE64: [&str; 14] = [
    "base64",
    "\"BASE64\"",
    "base64; charset=x",
    "base64 (was 7bit)",
    "base64 or none",
    "=?us-ascii?Q?base64?=",
    "base64\nContent-Transfer-Encoding: x-unknown",
    "x-unknown\nContent-Transfer-Encoding: base64",
    "7bit\nContent-Transfer-Encoding: base64",
    "x-yencode\nContent-Transfer-Encoding: base64",
    "base64;",
    "base64 ;\nContent-Type: application/x-a; name=a",
    "\"base64\nContent-Type: application/x-a; name=\"a\"",
    "base64;\nX-Id: 2",
];

const FIELDS_LEFT_OPEN: [&str; 5] = [
    "Content-Type: application/x-a;\n",
    "Content-Type: application/x-a; name=\"a\n",
    "Content-Disposition: attachment;\n",
    "Content-Type: application/x-a;\nname=\"a:b\"\n",
    "Content-Type: application/x-a;\nContent-Transfer-Encoding: base64; a=b\n",
];

fn parts_no_mail_program_passes_over() -> Vec<(String, String)> {
    let entity = format!("Content-Transfer-Encoding: base64\n\n{IN_BASE64}\n");
    let commented = entity.replace("base64", "base64 (was 7bit)");
    let mut parts = vec![
        (
            "part-of-another-disposition".to_owned(),
            "mixed",
            format!("Content-Type: text/plain\nContent-Disposition: x\n{entity}"),
        ),
        (
            "part-attaching".to_owned(),
            "mixed",
            format!("Content-Type: message/rfc822\n\nX-Id: 1\n{commented}"),
        ),
    ];
    for subtype in ["signed", "parallel", "related", "encrypted", "html"] {
        parts.push((format!("second-part-of-{subtype}"), subtype, entity.clone()));
    }
    parts
        .into_iter()
        .map(|(name, subtype, part)| {
            let text = format!(
                "X-Id: 1\nContent-Type: multipart/{subtype}; boundary=b\n\n--b\n\nwords\n--b\n{part}--b--\n"
            );
            (format!("{name}-in-a-part"), text)
        })
        .collect()
}

fn base64_as_mail_readers_still_read_it() -> [(&'static str, String); 9] {
    let (start, rest) = IN_BASE64.split_at(20);
    let spaced: String = IN_BASE64.chars().flat_map(|letter| [letter, ' ']).collect();
    [
        ("plain", format!("{IN_BASE64}\n")),
        ("blank-before", format!(" {IN_BASE64}\n")),
        ("indented", format!("  {start}\n  {rest}\n")),
        ("blank-inside", format!("{start} {rest}\n")),
        ("comma-inside", format!("{start},{rest}\n")),
        ("after-a-dash", format!("-\n{IN_BASE64}\n")),
        ("after-another-alphabet", format!("\u{416}\n{IN_BASE64}\n")),
        ("quoted-as-a-reply", format!("> {start}\n> {rest}\n")),
        ("spaced", format!("{spaced}\n")),
    ]
}

fn texts_holding_what_is_carelessly_encoded() -> Vec<(String, String)> {
    let mut texts = parts_no_mail_program_passes_over();
    let mut stated: Vec<(String, String, String)> = Vec::new();
    for (written, body) in base64_as_mail_readers_still_read_it() {
        stated.push((format!("base64-{written}"), "base64".to_owned(), body));
    }
    for (number, name) in NAMES_OF_BASE64.into_iter().enumerate() {
        let body = format!("{IN_BASE64}\n");
        stated.push((format!("base64-named-{number}"), name.to_owned(), body));
    }
    for (number, field) in FIELDS_LEFT_OPEN.into_iter().enumerate() {
        let encoding = if field.contains("base64") {
            ""
        } else {
            "Content-Transfer-Encoding: base64\n"
        };
        let entity = format!("{field}{encoding}\n{IN_BASE64}\n");
        let name = format!("base64-under-a-field-left-open-{number}");
        texts.push((
            format!("{name}-in-a-part"),
            format!("X-Id: 1\nContent-Type: multipart/x; boundary=b\n\n--b\n{entity}--b--\n"),
        ));
        texts.push((name, format!("X-Id: 1\n{entity}")));
    }
    texts.push((
        "boundary-under-a-field-left-open-in-a-part".to_owned(),
        format!("X-Id: 1\nContent-Type: multipart/x;\nboundary=a:b\n\n--a:b\nContent-Type: a/b\n\n{MARK}--a:b--\n"),
    ));
    texts.push((
        "quoted-under-a-bounce-that-holds-nothing".to_owned(),
        format!(
            "Content-Transfer-Encoding: quoted-printable;\n\nFrom a@b Mon Dec  1 00:00:00 2025\nContent-Type: message/rfc822\n\nTo: b@c.d\n\nContent-Transfer-Encoding: quoted-printable;\nContent-Type: message/delivery-status\n\n{MARK}a=\n"
        ),
    ));
    texts.push((
        "base64-at-the-start-of-a-body-that-is-not-written-in-its-encoding".to_owned(),
        format!("X-Id: 1\nFROM: a\nTO: b\n\nwords\nContent-Transfer-Encoding: quoted-printable\n\nContent-Transfer-Encoding: base64\n\n{IN_BASE64}\n"),
    ));
    for (written, content_type) in [("", ""), ("-of-a-file", "\nContent-Type: application/x-a")] {
        let encoding = format!("x-yencode{content_type}");
        stated.push((format!("yenc{written}"), encoding, IN_YENC.to_owned()));
    }
    texts.extend(stated.into_iter().flat_map(|(name, encoding, body)| {
        let entity = format!("Content-Transfer-Encoding: {encoding}\n\n{body}");
        [
            (
                format!("{name}-in-a-part"),
                format!("X-Id: 1\nContent-Type: multipart/x; boundary=b\n\n--b\n{entity}--b--\n"),
            ),
            (
                format!("{name}-further-down"),
                format!("X-Id: 1\nFROM: a\nTO: b\n\nwords\n{entity}"),
            ),
            (name, format!("X-Id: 1\n{entity}")),
        ]
    }));
    texts
}

fn texts_under_an_encoding_that_is_not_used() -> Vec<(String, String)> {
    [
        "uuencode",
        "\"x-uuencode\"",
        "\"base64\"",
        "\"7bit\"",
        "\"8bit\"",
        "\"binary\"",
        "8bit;",
        "us-ascii",
        "utf-8",
        "base64\nContent-Transfer-Encoding: x-unknown",
        "x-uuencode\nContent-Transfer-Encoding: base64",
        "base64\n\nContent-Transfer-Encoding: \"base64\"\nContent-Type: text/plain; boundary=zz9",
    ]
    .into_iter()
    .enumerate()
    .flat_map(|(number, encoding)| {
        let entity = format!(
            "Content-Transfer-Encoding: {encoding}\n\n{MARK}width=80 and height=60\n{MARK}"
        );
        [
            (format!("unused-{number}"), format!("X-Id: 1\n{entity}")),
            (
                format!("unused-{number}-under-a-sender"),
                format!("X-Id: 1\nFROM: June\nTO: July\n{entity}"),
            ),
            (
                format!("unused-{number}-further-down"),
                format!("X-Id: 1\nFROM: June\nTO: July\n\nwords\n{entity}"),
            ),
        ]
    })
    .collect()
}

fn at_every_depth(innermost: Vec<(String, String)>) -> BTreeMap<String, String> {
    let mut at_this_depth = innermost;
    let mut texts = BTreeMap::new();
    for depth in 0..=DEEPEST {
        texts.extend(at_this_depth.iter().cloned());
        if depth < DEEPEST {
            at_this_depth = at_this_depth
                .iter()
                .flat_map(|(name, text)| {
                    [
                        (format!("{name}-attached"), format!("{ATTACHING}{text}")),
                        (
                            format!("{name}-status"),
                            format!("Content-Type: message/delivery-status\nX-Id: 1\n\n{text}"),
                        ),
                        (
                            format!("{name}-inside-text"),
                            format!("X-Id: 1\nFROM: a\nTO: b\n\nwords\n\n{text}"),
                        ),
                    ]
                })
                .collect();
        }
    }
    texts
}

fn past_the_deepest_level_opened(texts: Vec<(String, String)>) -> BTreeMap<String, String> {
    let attached = ATTACHING.repeat(PAST_THE_DEEPEST_LEVEL_OPENED);
    texts
        .into_iter()
        .flat_map(|(name, text)| {
            [
                (format!("{name}-deep"), format!("{attached}{text}")),
                (
                    format!("{name}-deep-inside-text"),
                    format!("{attached}X-Id: 1\nFROM: a\nTO: b\n\nwords\n\n{text}"),
                ),
            ]
        })
        .collect()
}

fn texts_holding_what_is_encoded_past_a_limit_of_the_supported_format() -> [(String, String); 2] {
    let words = "X-Id: 1\nFROM: a\nTO: b\n\nwords\n";
    let harmless =
        "Content-Transfer-Encoding: base64\n\nd29yZHMgb2YgYSB0ZXh0IHRoYXQgZ29lcyBvbgo=\n\n"
            .repeat(MORE_THAN_THE_DEEPEST_LEVEL_IN_A_ROW);
    let long = " name=value;\n".repeat(LINES_OF_A_HEADER_TOO_LONG);
    [
        (
            "after-many-others".to_owned(),
            format!("{words}{harmless}Content-Transfer-Encoding: base64\n\n{IN_BASE64}\n"),
        ),
        (
            "under-a-header-too-long".to_owned(),
            format!(
                "{words}Content-Transfer-Encoding: base64\nContent-Type: a/b;\n{long}\n{IN_BASE64}\n"
            ),
        ),
    ]
}

fn texts_whose_encoded_content_a_limit_hides() -> BTreeMap<String, String> {
    let fields = "Content-Type: a/b\n".repeat(MORE_FIELDS_THAN_ARE_READ);
    let body = format!("Content-Transfer-Encoding: base64\n\n{IN_BASE64}\n");
    BTreeMap::from([(
        "behind-more-fields-than-are-read".to_owned(),
        format!("X-Id: 1\n{fields}{body}"),
    )])
}

fn is_parts_inside_a_text(name: &str) -> bool {
    (name.starts_with("parts") || name.contains("in-a-part")) && name.contains("inside-text")
}

fn long_texts_of_fields() -> BTreeMap<String, String> {
    [
        "7bit",
        "base64",
        "quoted-printable",
        "x-yencode",
        "x-binhex",
    ]
    .into_iter()
    .flat_map(|encoding| {
        let field = format!("Content-Transfer-Encoding: {encoding}\n");
        [
            (
                format!("{encoding}-fields"),
                field.repeat(FIELDS_IN_A_LONG_TEXT),
            ),
            (
                format!("{encoding}-field-records"),
                format!("{field}\nsome words\n\n").repeat(FIELDS_IN_A_LONG_TEXT),
            ),
        ]
    })
    .map(|(name, fields)| {
        (
            name,
            format!("X-Id: 1\nFROM: a\nTO: b\n\nsome words\n{fields}"),
        )
    })
    .collect()
}

#[test]
fn something_is_opened_in_a_text_only_where_it_is_found_at_every_depth() {
    let directory = scratch_directory("mail-look-alikes").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("own.ndb"), AT_THE_START).unwrap();
    let image = compile(&databases, &directory, "look-alikes")
        .unwrap()
        .image;
    let mut holding_nothing = at_every_depth(texts_holding_nothing_encoded());
    holding_nothing.extend(past_the_deepest_level_opened(
        texts_holding_nothing_encoded(),
    ));
    holding_nothing.extend(long_texts_of_fields());
    holding_nothing.extend(at_every_depth(texts_under_an_encoding_that_is_not_used()));
    holding_nothing.extend([(
        "written-in-one-of-two-encodings-further-down".to_owned(),
        "X-Id: 1\nFROM: a\nTO: b\n\nwords\nContent-Transfer-Encoding: quoted-printable\nContent-Transfer-Encoding: base64\n\nMARKEDd29yZHMgb2YgYSB0ZXh0IHRoYXQgZ29lcyBvbgo\n".to_owned(),
    )]);
    let mut holding = at_every_depth(texts_holding_what_is_encoded());
    holding.extend(at_every_depth(texts_holding_what_is_carelessly_encoded()));
    holding.retain(|name, _| !is_parts_inside_a_text(name));
    let mut past_the_deepest = past_the_deepest_level_opened(texts_holding_what_is_encoded());
    past_the_deepest
        .retain(|name, _| !name.starts_with("uuencoded") && !is_parts_inside_a_text(name));
    holding.extend(past_the_deepest);
    holding.extend(texts_holding_what_is_encoded_past_a_limit_of_the_supported_format());
    assert!(holding_nothing.len() > 2_000 && holding.len() > 120);

    for (texts, expected) in [
        (holding_nothing, "clean"),
        (holding, "detected"),
        (texts_whose_encoded_content_a_limit_hides(), "incomplete"),
    ] {
        let folder = directory.join(expected);
        std::fs::create_dir(&folder).unwrap();
        for (name, text) in &texts {
            write_file(&folder.join(name), text.as_bytes()).unwrap();
        }
        let output = Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .args(["scan", "--output.format=json-lines", "--image"])
            .arg(&image)
            .arg(&folder)
            .output()
            .unwrap();
        let results: Vec<Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(results.len(), texts.len());
        let others: Vec<String> = results
            .iter()
            .filter(|result| result["verdict"] != expected)
            .map(|result| {
                format!(
                    "{} {} {}",
                    result["path"], result["verdict"], result["findings"]
                )
            })
            .collect();
        assert!(
            others.is_empty(),
            "{} of {} are not {expected}: {:#?}",
            others.len(),
            texts.len(),
            others.iter().take(12).collect::<Vec<_>>()
        );
    }
}
