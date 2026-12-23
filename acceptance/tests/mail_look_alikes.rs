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

fn is_parts_inside_a_text(name: &str) -> bool {
    name.starts_with("parts") && name.contains("inside-text")
}

fn long_texts_of_fields() -> BTreeMap<String, String> {
    ["base64", "quoted-printable"]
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
    let mut holding = at_every_depth(texts_holding_what_is_encoded());
    holding.retain(|name, _| !is_parts_inside_a_text(name));
    let mut holding_too_deep = past_the_deepest_level_opened(texts_holding_what_is_encoded());
    holding_too_deep
        .retain(|name, _| !name.starts_with("uuencoded") && !is_parts_inside_a_text(name));
    assert!(holding_nothing.len() > 2_000 && holding.len() > 120);

    for (texts, expected) in [
        (holding_nothing, "clean"),
        (holding, "detected"),
        (holding_too_deep, "incomplete"),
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
