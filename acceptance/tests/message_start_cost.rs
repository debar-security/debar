#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &[u8] = b"0:0:4d41474943:Own:CL_TYPE_ANY:CL_TYPE_BINARY_DATA\n";
const ONE_SIGNATURE: &[u8] = b"Own.Mark:0:*:5a5a5a51\n";
const TEXT_LENGTH: usize = 1 << 20;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;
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

#[test]
fn looking_for_a_messages_header_is_charged_what_it_costs() {
    let directory = scratch_directory("message-start-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES).unwrap();
    write_file(&databases.join("own.ndb"), ONE_SIGNATURE).unwrap();
    let image = compile(&databases, &directory, "message-start-cost")
        .unwrap()
        .image;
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
