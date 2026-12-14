#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const RUN_LENGTH: usize = 2048;
const STARTS_ALLOWED: usize = 200_000;
const OBJECT_LENGTH: usize = 256 * 1024;
const SCAN_TIME_MILLISECONDS: u64 = 100;
const WORK_IN_A_MILLISECOND: u64 = 31_590;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;

fn long_run_over_a_range() -> String {
    format!(
        "Test.LongRun:0:0,{STARTS_ALLOWED}:{}42\n",
        "41".repeat(RUN_LENGTH - 1)
    )
}

fn instructions_and_limits(image: &Path, input: &Path, into: &Path) -> (u64, Value) {
    let profile = into.join("callgrind.out");
    let report = into.join("report.jsonl");
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image)
        .arg("--max-scan-time")
        .arg(SCAN_TIME_MILLISECONDS.to_string())
        .arg(input)
        .arg(&report))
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
    let first_object: Value = serde_json::from_str(
        std::fs::read_to_string(&report)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    (instructions, first_object["limits"].clone())
}

#[test]
fn comparing_a_long_run_at_every_start_of_a_range_stops_within_its_scan_time() {
    let directory = scratch_directory("compared-bytes-work").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(
        &databases.join("local.ndb"),
        long_run_over_a_range().as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "long-run").unwrap();
    let compared = directory.join("compared");
    write_file(&compared, &vec![b'A'; OBJECT_LENGTH]).unwrap();
    let small = directory.join("small");
    write_file(&small, b"a small clean file to scan\n").unwrap();

    let (scanning, limits) = instructions_and_limits(&compiled.image, &compared, &directory);
    let (scanning_small, _) = instructions_and_limits(&compiled.image, &small, &directory);

    assert_eq!(limits, serde_json::json!(["scan-time"]));
    let allowed =
        SCAN_TIME_MILLISECONDS * WORK_IN_A_MILLISECOND * MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK;
    let spent = scanning.saturating_sub(scanning_small);
    assert!(
        spent <= allowed,
        "{spent} instructions past a small file's {scanning_small}, at most {allowed}"
    );
}
