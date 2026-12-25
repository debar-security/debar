#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const ONE_SIGNATURE: &[u8] = b"Own.Mark:0:*:5a5a5a51\n";
const TEXT_LENGTH: usize = 1 << 18;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;
const NOTICE: &str = "(This file must be converted with BinHex";

fn filled_with(start: &str, piece: &str) -> String {
    format!("{start}{}", piece.repeat(TEXT_LENGTH.div_ceil(piece.len())))
}

fn in_utf_16(text: &str) -> Vec<u8> {
    format!("\u{feff}{text}")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn image_of_one_signature(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("own.ndb"), ONE_SIGNATURE).unwrap();
    compile(&databases, directory, "image").unwrap().image
}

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
    let work = report.get("work_units").and_then(Value::as_u64).unwrap();
    (instructions, work)
}

#[test]
fn reading_what_follows_a_mark_of_encoded_data_is_charged_what_it_costs() {
    let directory = scratch_directory("encoded-text-cost").unwrap();
    let image = image_of_one_signature(&directory);
    let input = directory.join("text");
    write_file(&input, b"a").unwrap();
    let (instructions_for_nothing, work_for_nothing) = measured(&image, &input, &directory);
    let long_name = format!("begin 644 {}\n", "a".repeat(9_000));
    let quote = ">".repeat(20_000);
    let quoted = format!("{quote}begin 644 a\n{quote}x\n");
    let base64 = format!("begin-base64 644 a\n{}\n", "A".repeat(9_001));
    let notice_far_from_white_space = format!("{}\n{}", NOTICE.repeat(200), " ".repeat(9_000));
    let notices = format!("{NOTICE}\n");
    let mut mischarged = Vec::new();
    for (what, text) in [
        ("headers", filled_with("", "begin 644 a\n")),
        ("headers on one line", filled_with("", "see begin 644 a ")),
        ("headers of long names", filled_with("", &long_name)),
        ("long quotes", filled_with("", &quoted)),
        ("base64 of no whole length", filled_with("", &base64)),
        ("notices", filled_with("", &notices)),
        (
            "white space after notices",
            filled_with("", &notice_far_from_white_space),
        ),
        ("brackets after a notice", filled_with(NOTICE, "(")),
        ("scripts of no length", filled_with("", "#@~^AAAAAA= ")),
        ("a file of words", filled_with("begin a\n", "some words\n")),
        ("a file of one line", filled_with("begin a\n", "!")),
        ("a file of short lines", filled_with("begin a\n", "?\n")),
        (
            "a file of lines cut in base64",
            filled_with("begin a\n", "A\nA\nA\n?\n"),
        ),
        (
            "a file of lines in base64",
            filled_with("begin a\n", &format!("{}?", "A".repeat(253))),
        ),
        (
            "a file of short lines of references",
            filled_with("begin a\n", "A&\n"),
        ),
        ("a file of references", filled_with("begin a\n", "&lt;")),
        ("a file of blank lines", filled_with("begin a\n", "\n")),
    ] {
        for (characters, contents) in [("bytes", text.clone().into()), ("UTF-16", in_utf_16(&text))]
        {
            write_file(&input, &contents).unwrap();
            let (instructions, work) = measured(&image, &input, &directory);
            let for_a_unit = instructions
                .saturating_sub(instructions_for_nothing)
                .checked_div(work.saturating_sub(work_for_nothing))
                .unwrap();
            if for_a_unit > MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK {
                mischarged.push(format!("{what} in {characters}: {for_a_unit}"));
            }
        }
    }
    assert!(
        mischarged.is_empty(),
        "instructions for a unit of work: {mischarged:#?}"
    );
}
