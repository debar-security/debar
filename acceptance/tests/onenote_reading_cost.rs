#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;
use std::process::Command;

use acceptance::hostile_onenote_files::{hostile_packages, hostile_sections_on_disk};
use acceptance::onenote_file::section_on_disk;
use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str =
    "0:0:e4525c7b8cd8a74daeb15378d02996d3:OneNote:CL_TYPE_ANY:CL_TYPE_ONENOTE\n";
const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 10;
const SHAPES_WHOSE_COST_IS_SCANNING_THE_FILES_THEY_HOLD: [&str; 8] = [
    "small file data",
    "bare marks",
    "lists within lists",
    "many references",
    "many objects",
    "many attached files",
    "fragments of a file",
    "blobs no object names",
];
const MEASURED_AT_ONCE: usize = 4;
const BYTES_OF_EACH_FILE: usize = 48 * 1024;

fn units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

fn instructions_to_scan(image: &Path, input: &Path, into: &Path) -> u64 {
    let profile = into.join("callgrind.out");
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let text = std::fs::read_to_string(&profile).unwrap();
    text.lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

#[test]
fn reading_a_onenote_section_costs_about_what_it_is_charged_whatever_the_section_repeats() {
    let directory = scratch_directory("onenote-reading-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "onenote-reading-cost").unwrap();
    let measured = |named: &str, section: &[u8]| {
        let its_own = directory.join(named);
        std::fs::create_dir(&its_own).unwrap();
        let input = its_own.join("section");
        write_file(&input, section).unwrap();
        (
            instructions_to_scan(&compiled.image, &input, &its_own),
            units_to_scan(&compiled.image, &input),
        )
    };
    let (started, charged_to_start) = measured("nothing", &section_on_disk(&[]).bytes);
    let sections: Vec<_> = hostile_sections_on_disk(BYTES_OF_EACH_FILE)
        .into_iter()
        .map(|(named, section)| (format!("on disk, {named}"), named, section))
        .chain(
            hostile_packages(BYTES_OF_EACH_FILE)
                .into_iter()
                .map(|(named, section)| (format!("packaged, {named}"), named, section)),
        )
        .filter(|(_, named, _)| !SHAPES_WHOSE_COST_IS_SCANNING_THE_FILES_THEY_HOLD.contains(named))
        .collect();
    let out_of_step = std::sync::Mutex::new(Vec::new());
    let (measured, out_of_step_of_all) = (&measured, &out_of_step);
    std::thread::scope(|threads| {
        for some in sections.chunks(sections.len().div_ceil(MEASURED_AT_ONCE)) {
            threads.spawn(move || {
                for (named, _, section) in some {
                    let (spent, charged) = measured(named, section);
                    let spent = spent.saturating_sub(started);
                    let charged = charged.saturating_sub(charged_to_start).max(1);
                    let line = format!(
                        "{named}: {spent} instructions for {charged} units, {} each",
                        spent.div_euclid(charged)
                    );
                    println!("{line}");
                    let costs = charged.saturating_mul(FEWEST_INSTRUCTIONS_FOR_A_UNIT)
                        ..=charged.saturating_mul(MOST_INSTRUCTIONS_FOR_A_UNIT);
                    if !costs.contains(&spent) {
                        out_of_step_of_all.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    assert_eq!(out_of_step.into_inner().unwrap(), Vec::<String>::new());
}
