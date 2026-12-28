#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::uuencoded_text::{each_line_after, in_base64, uuencoded};
use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const ONE_SIGNATURE: &[u8] = b"Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const NO_TIME_FOR_EXTRA_CONTENT: &str = "--limits.extra-content-work=1ms";
const LESS_MEMORY_THAN_A_FILE_TAKES: &str = "--memory.extra-content=512KiB";
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;
const TWICE_THE_COST_IN_TENTHS: u64 = 22;
const BYTES_OF_EACH_FILE: usize = 512 * 1024;
const MOST_TIMES_THE_COST_OF_ONE_BLOCK: u64 = 3;
const BLOCKS_WITHIN_ANOTHER: usize = 10;
const HEADER_OF_A_MESSAGE: &[u8] = b"X-Id: 1\nFROM: a\nTO: b\n\n";
const CHARACTERS_QUOTED_BY: usize = 900;

type OneMore = fn(&[u8]) -> Vec<u8>;

fn words(length: usize) -> Vec<u8> {
    b"some words of a text\n"
        .iter()
        .copied()
        .cycle()
        .take(length)
        .collect()
}

fn nested_to(length: usize, one_more: OneMore) -> Vec<u8> {
    nested_as_deep_as(BLOCKS_WITHIN_ANOTHER, length, one_more)
}

fn nested_as_deep_as(depth: usize, length: usize, one_more: OneMore) -> Vec<u8> {
    let grown = one_more(&words(BYTES_OF_EACH_FILE)).len();
    let mut innermost = length;
    for _ in 0..depth {
        innermost = innermost.saturating_mul(BYTES_OF_EACH_FILE).div_ceil(grown);
    }
    (0..depth).fold(words(innermost), |inner, _| one_more(&inner))
}

fn repeated_to(length: usize, text: &[u8]) -> Vec<u8> {
    text.repeat(length.div_ceil(text.len()))
}

fn hostile_texts(length: usize) -> Vec<(&'static str, Vec<u8>)> {
    let quoted_by = ">".repeat(CHARACTERS_QUOTED_BY);
    let quoted = |text: &[u8]| each_line_after(&quoted_by, text);
    let ever_longer_quotes: Vec<u8> = (1..CHARACTERS_QUOTED_BY)
        .flat_map(|count| each_line_after(&">".repeat(count), &uuencoded("a", &words(45))))
        .take(length)
        .collect();
    let behind_words = |text: Vec<u8>| [b"words\n".to_vec(), text].concat();
    vec![
        (
            "base64 within base64",
            nested_to(length, |inner| in_base64("a", inner)),
        ),
        (
            "base64 within base64 that goes on behind padding",
            nested_to(length, |inner| {
                let text = in_base64("a", inner);
                let (begin, lines) = text.split_first_chunk::<21>().unwrap();
                [begin.as_slice(), b"QQ==\n", lines].concat()
            }),
        ),
        (
            "blocks within blocks behind words",
            nested_to(length, |inner| {
                [b"words\n".to_vec(), uuencoded("a", inner)].concat()
            }),
        ),
        ("a file in its plain form", {
            uuencoded("a", &words(length.saturating_mul(2) / 3))
        }),
        (
            "blocks of three bytes",
            repeated_to(length / 8, b"begin 644 a\n#86)C\nend\n"),
        ),
        (
            "a block behind a long quote",
            behind_words(quoted(&uuencoded(
                "a",
                &words(length.div_ceil(CHARACTERS_QUOTED_BY).saturating_mul(45)),
            ))),
        ),
        (
            "beginnings behind a long quote",
            behind_words(repeated_to(length, &quoted(b"begin 644 a\n"))),
        ),
        (
            "blocks behind ever longer quotes",
            behind_words(ever_longer_quotes),
        ),
        (
            "lines behind an end",
            [
                uuencoded("a", &words(3)),
                repeated_to(length, b"M96YC;V1E9\"!W;W)D<RP@\n"),
            ]
            .concat(),
        ),
    ]
}

fn units_of_extra_work(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured
        .get("extra_content_work_units")
        .and_then(Value::as_u64)
        .unwrap()
}

fn instructions(image: &Path, input: &Path, into: &Path, settings: &[&str]) -> u64 {
    let profile = into.join("callgrind.out");
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["scan", "--confinement.required=false", "--image"])
        .arg(image)
        .args(settings)
        .arg(input)
        .output()
        .unwrap();
    assert!(!output.stdout.is_empty(), "the scan wrote no result");
    std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

fn image_of_one_signature(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("own.ndb"), ONE_SIGNATURE).unwrap();
    compile(&databases, directory, "image").unwrap().image
}

#[test]
fn a_hostile_text_twice_as_long_costs_twice_as_much_and_all_of_it_is_charged() {
    let directory = scratch_directory("uuencoded-files-cost").unwrap();
    let image = image_of_one_signature(&directory);
    let input = directory.join("text");
    let costs = |text: &[u8]| {
        write_file(&input, text).unwrap();
        let spent = |settings: &[&str]| instructions(&image, &input, &directory, settings);
        (
            spent(&[]).saturating_sub(spent(&[NO_TIME_FOR_EXTRA_CONTENT])),
            units_of_extra_work(&image, &input),
        )
    };
    let mut too_costly = Vec::new();
    let of_twice_the_length = hostile_texts(BYTES_OF_EACH_FILE.saturating_mul(2));
    for ((shape, text), (_, twice)) in hostile_texts(BYTES_OF_EACH_FILE)
        .into_iter()
        .zip(of_twice_the_length)
    {
        let (spent, charged) = costs(&text);
        let (spent_on_twice, charged_for_twice) = costs(&twice);
        let line = format!(
            "{shape}: {spent} instructions for {charged} units, {spent_on_twice} for \
{charged_for_twice} at twice the length"
        );
        println!("{line}");
        let paid_for = |charged: u64| charged.saturating_mul(MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK);
        if spent > paid_for(charged)
            || spent_on_twice > paid_for(charged_for_twice)
            || charged_for_twice > charged.saturating_mul(TWICE_THE_COST_IN_TENTHS) / 10
        {
            too_costly.push(line);
        }
    }
    assert_eq!(too_costly, Vec::<String>::new());
}

#[test]
fn blocks_within_blocks_that_memory_cannot_hold_are_not_decoded_again_for_each_level() {
    let directory = scratch_directory("uuencoded-files-nested-cost").unwrap();
    let image = image_of_one_signature(&directory);
    let input = directory.join("text");
    let spent_on = |text: &[u8]| {
        write_file(&input, text).unwrap();
        instructions(&image, &input, &directory, &[LESS_MEMORY_THAN_A_FILE_TAKES])
    };
    let in_one = |inner: &[u8]| in_base64("a", inner);
    let length = BYTES_OF_EACH_FILE.saturating_mul(2);
    let nested = spent_on(&nested_to(length, in_one));
    let one = spent_on(&in_one(&words(length.saturating_mul(3) / 4)));
    println!("{nested} instructions for blocks within blocks, {one} for one of their length");
    assert!(nested <= one.saturating_mul(MOST_TIMES_THE_COST_OF_ONE_BLOCK));
}

#[test]
fn messages_within_messages_twice_as_deep_cost_twice_as_much() {
    let directory = scratch_directory("uuencoded-files-messages-cost").unwrap();
    let image = image_of_one_signature(&directory);
    let input = directory.join("text");
    let charged_at = |depth: usize| {
        let text = nested_as_deep_as(depth, BYTES_OF_EACH_FILE, |inner| {
            [HEADER_OF_A_MESSAGE, &in_base64("a", inner)].concat()
        });
        write_file(&input, &text).unwrap();
        units_of_extra_work(&image, &input)
    };
    let charged = [2, 4, 8].map(charged_at);
    println!("{charged:?} units for messages 2, 4 and 8 deep");
    for (less, more) in charged.iter().zip(charged.iter().skip(1)) {
        assert!(*more <= less.saturating_mul(TWICE_THE_COST_IN_TENTHS) / 10);
    }
}
