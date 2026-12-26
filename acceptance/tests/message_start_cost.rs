#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &[u8] = b"0:0:4d41474943:Own:CL_TYPE_ANY:CL_TYPE_BINARY_DATA\n";
const ONE_SIGNATURE: &[u8] = b"Own.Mark:0:*:5a5a5a51\n";
const TEXT_LENGTH: usize = 1 << 20;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;
const MOST_INSTRUCTIONS_FOR_A_BYTE_OF_FIELDS: u64 = 10_000;
const STATED_LENGTH: usize = 1 << 18;
const A_TEXT: &str = "X-Id: 1\nFROM: a\nTO: b\n\nsome words\n";
const ENCODINGS: [&str; 5] = [
    "7bit",
    "base64",
    "quoted-printable",
    "x-yencode",
    "x-binhex",
];
const A_PART: &str = "X-Id: 1\nContent-Type: multipart/x; boundary=b\n\n--b\n\nsome words\n";
const A_SECTION: &str = "X-Id: 1\nContent-Type: multipart/x; boundary=other\n\n";
const NO_FIELD: &[u8] = b"no field\n";

fn measured(image: &Path, input: &Path, into: &Path) -> (u64, u64) {
    let profile = into.join("callgrind.out");
    let output = run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let instructions = std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap();
    let report: Value = serde_json::from_slice(&output).unwrap();
    (instructions, report["work_units"].as_u64().unwrap())
}

fn image_in(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES).unwrap();
    write_file(&databases.join("own.ndb"), ONE_SIGNATURE).unwrap();
    compile(&databases, directory, "message-start-cost")
        .unwrap()
        .image
}

fn texts_that_state_encodings_again_and_again() -> Vec<(String, String)> {
    let mut repeated = Vec::new();
    for encoding in ENCODINGS {
        let field = format!("Content-Transfer-Encoding: {encoding}\n");
        repeated.extend([
            (format!("fields {encoding}"), A_TEXT, field.clone()),
            (
                format!("fields {encoding} with a type"),
                A_TEXT,
                format!("{field}Content-Type: a/b\n"),
            ),
            (
                format!("records {encoding}"),
                A_TEXT,
                format!("{field}\nsome words\n\n"),
            ),
            (
                format!("records in a part {encoding}"),
                A_PART,
                format!("{field}\nsome words\n\n"),
            ),
            (
                format!("records in parts of their own {encoding}"),
                A_PART,
                format!("--b\n\nwords\n{field}\nsome words\n"),
            ),
            (
                format!("messages in a text {encoding}"),
                A_TEXT,
                format!("\nReceived: a\n{field}\nwords\n"),
            ),
            (
                format!("attached {encoding}"),
                "",
                format!("X-Id: 1\nContent-Type: message/rfc822\n{field}\n"),
            ),
        ]);
    }
    for boundary in ["", "a", "a\""] {
        repeated.push((
            format!("one header repeating the boundary {boundary:?}"),
            "X-Id: 1\nContent-Type: multipart/x;",
            format!(" boundary=\"{boundary}\""),
        ));
    }
    for below in [
        "",
        "X-Id: 1\n",
        "Content-Type: a/b\n",
        "Content-Type: a/b\n\nwords\n",
    ] {
        repeated.push((
            format!("delimiters stated by no header above {below:?}"),
            A_SECTION,
            format!("--a\n{below}"),
        ));
    }
    let delimiters = (0..STATED_LENGTH / 32).fold(String::new(), |mut lines, number| {
        lines.push_str("--");
        lines.push_str(&number.to_string());
        lines.push_str("\nContent-Type: a/b\n\nwords\n");
        lines
    });
    repeated.push((
        "delimiters that all differ".to_owned(),
        A_SECTION,
        delimiters,
    ));
    repeated
        .into_iter()
        .map(|(name, before, unit)| {
            let times = STATED_LENGTH.div_ceil(unit.len());
            (
                name,
                format!("{before}{}\nsome words\n", unit.repeat(times)),
            )
        })
        .chain(sections_whose_boundaries_nearly_match())
        .collect()
}

fn boundaries_that_go_on_from(start: &str) -> String {
    (b'0'..=b'9')
        .chain(b'a'..=b'z')
        .chain(*b"!#$%&+-.^_`{|}~")
        .map(char::from)
        .map(|next| ["; boundary=", start, &next.to_string(), start].concat())
        .collect()
}

fn sections_whose_boundaries_nearly_match() -> Vec<(String, String)> {
    let long = "ab".repeat(400);
    [
        (
            "short",
            boundaries_that_go_on_from("ab"),
            "--ab\n".to_owned(),
        ),
        (
            "long",
            boundaries_that_go_on_from(&long),
            format!("--{long}\n"),
        ),
        (
            "long above short lines",
            boundaries_that_go_on_from(&long),
            "--ab\n".to_owned(),
        ),
        (
            "of marks",
            format!("; boundary={}ab", "<\"".repeat(20_000)),
            format!("--{}a\n", "<".repeat(60)),
        ),
    ]
    .into_iter()
    .map(|(name, stated, delimiter)| {
        let times = STATED_LENGTH.div_ceil(delimiter.len());
        let lines = delimiter.repeat(times);
        (
            format!("boundaries that nearly match, {name}"),
            format!("X-Id: 1\nContent-Type: multipart/x{stated}\n\n{lines}"),
        )
    })
    .collect()
}

#[test]
fn looking_for_what_is_encoded_costs_in_step_with_the_text_and_is_charged() {
    let directory = scratch_directory("message-found-cost").unwrap();
    let image = image_in(&directory);
    let input = directory.join("text");
    let words = "words of a text that goes on\n".repeat(4);
    write_file(&input, words.as_bytes()).unwrap();
    let (of_a_small_text, units_of_a_small_text) = measured(&image, &input, &directory);
    let mut mischarged = Vec::new();
    for (name, text) in texts_that_state_encodings_again_and_again() {
        write_file(&input, text.as_bytes()).unwrap();
        let (instructions, units) = measured(&image, &input, &directory);
        let instructions = instructions.saturating_sub(of_a_small_text);
        let per_unit = instructions / units.saturating_sub(units_of_a_small_text).max(1);
        let per_byte = instructions / u64::try_from(text.len()).unwrap();
        println!("{name}: {per_unit} instructions a unit of work, {per_byte} a byte");
        if per_unit > MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK
            || per_byte > MOST_INSTRUCTIONS_FOR_A_BYTE_OF_FIELDS
        {
            mischarged.push(format!("{name}: {per_unit} a unit, {per_byte} a byte"));
        }
    }
    assert!(mischarged.is_empty(), "{mischarged:#?}");
}

#[test]
fn looking_for_a_messages_header_is_charged_what_it_costs() {
    let directory = scratch_directory("message-start-cost").unwrap();
    let image = image_in(&directory);
    let mut mischarged = Vec::new();
    for line in [
        "INFO: a line of a log that begins as a field of a header does\n",
        "2026-12-23 10:00:01 INFO a line of a log with its time\n",
        "a:\n",
        "Content-Type: text/plain\n",
        "Content-Transfer-Encoding: 7bit\n",
        "\n",
    ] {
        let lines = line.repeat(TEXT_LENGTH.div_ceil(line.len()));
        let input = directory.join("text");
        write_file(&input, lines.as_bytes()).unwrap();
        let (instructions, units) = measured(&image, &input, &directory);
        write_file(&input, &[NO_FIELD, lines.as_bytes()].concat()).unwrap();
        let (without, units_without) = measured(&image, &input, &directory);
        let per_unit =
            instructions.saturating_sub(without) / units.saturating_sub(units_without).max(1);
        println!("{line:?}: {per_unit} instructions a unit of work");
        if per_unit > MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK {
            mischarged.push(format!("{line:?}: {per_unit}"));
        }
    }
    assert!(
        mischarged.is_empty(),
        "more than {MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK} instructions a unit: {mischarged:?}"
    );
}
