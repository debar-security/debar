#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use acceptance::symbian::{OldRecord, OldSymbianPackage, Packing};
use acceptance::symbian_hostile::hostile_files;
use acceptance::{
    compile, instruction_counter, instructions_to_measure_scan, native_scan, release_binaries, run,
    scratch_directory, target_directory, workspace_root, write_file,
};

const FEWER: usize = 256;
const MORE: usize = 640;
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 5;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;
const FEWEST_UNITS_THAT_TELL_A_COST: u64 = 4_000;
const MEASURED_AT_ONCE: usize = 4;

const CONTENTS: [&str; 2] = ["required", "extra"];

struct Counted {
    instructions: u64,
    units: u64,
}

struct Measured {
    case: String,
    instructions: u64,
    units: u64,
    longer_by: u64,
}

fn cost_example() -> PathBuf {
    run(Command::new(option_env!("CARGO").unwrap_or("cargo"))
        .args([
            "build",
            "--release",
            "--locked",
            "-p",
            "debar-formats",
            "--example",
            "symbian_cost",
        ])
        .current_dir(workspace_root()))
    .unwrap();
    target_directory()
        .join("release")
        .join("examples")
        .join("symbian_cost")
}

fn counted(example: &Path, content: &str, input: &Path) -> Counted {
    let profile = input.with_extension("callgrind");
    let output = run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(example)
        .arg(content)
        .arg(input))
    .unwrap();
    let units = String::from_utf8(output)
        .unwrap()
        .split_once(' ')
        .and_then(|(units, _)| units.parse().ok())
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
    Counted {
        instructions,
        units,
    }
}

#[test]
fn reading_a_symbian_package_is_charged_what_it_costs() {
    let directory = scratch_directory("symbian-work-cost").unwrap();
    let example = cost_example();
    let pairs: Vec<_> = hostile_files(FEWER)
        .into_iter()
        .zip(hostile_files(MORE))
        .enumerate()
        .collect();
    let measured: Vec<Measured> = thread::scope(|scope| {
        let workers: Vec<_> = (0..MEASURED_AT_ONCE)
            .map(|worker| {
                let (pairs, example, directory) = (&pairs, &example, &directory);
                scope.spawn(move || {
                    pairs
                        .iter()
                        .skip(worker)
                        .step_by(MEASURED_AT_ONCE)
                        .flat_map(|(place, (fewer, more))| {
                            CONTENTS.map(|content| {
                                let [from, to] = [fewer, more].map(|file| {
                                    let input = directory
                                        .join(format!("{place}-{content}-{}", file.bytes.len()));
                                    write_file(&input, &file.bytes).unwrap();
                                    counted(example, content, &input)
                                });
                                Measured {
                                    case: format!("{place}, {}, {content}", more.shape),
                                    instructions: to.instructions.saturating_sub(from.instructions),
                                    units: to.units.saturating_sub(from.units),
                                    longer_by: u64::try_from(more.bytes.len() - fewer.bytes.len())
                                        .unwrap(),
                                }
                            })
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    let mischarged: Vec<String> = measured
        .iter()
        .filter_map(|cost| {
            let per_unit = cost.instructions / cost.units.max(1);
            println!(
                "{}: {per_unit} instructions a unit of work, {} units, {} instructions, {} bytes",
                cost.case, cost.units, cost.instructions, cost.longer_by
            );
            let is_charged = if cost.units < FEWEST_UNITS_THAT_TELL_A_COST {
                cost.instructions
                    <= FEWEST_UNITS_THAT_TELL_A_COST * MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK
                        + cost.longer_by
            } else {
                (LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK)
                    .contains(&per_unit)
            };
            (!is_charged).then(|| format!("{}: {per_unit}", cost.case))
        })
        .collect();
    assert!(mischarged.is_empty(), "{mischarged:#?}");
}

fn package_that_names_itself(records: usize) -> Vec<u8> {
    const BYTES_OF_A_RECORD: usize = 48;
    let package = OldSymbianPackage {
        packing: Packing::Stored,
        records: vec![OldRecord::file(b""); records],
        ..OldSymbianPackage::holding(&[])
    };
    let mut file = package.bytes();
    file[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let length = u32::try_from(file.len()).unwrap().to_le_bytes();
    for record in 0..records {
        let at = package.records_at() + record * BYTES_OF_A_RECORD;
        for (field, value) in [(28, length), (32, [0; 4]), (36, length)] {
            file[at + field..at + field + 4].copy_from_slice(&value);
        }
    }
    file
}

#[test]
fn scanning_a_symbian_package_that_names_itself_is_charged_what_it_costs() {
    const RECORDS: usize = 30;
    const REFUSED_FILES: usize = 5_000;
    let directory = scratch_directory("symbian-names-itself").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("local.ndb"),
        b"Test.First:0:*:46495253544d41524b\n",
    )
    .unwrap();
    let image = compile(&databases, &directory, "names-itself")
        .unwrap()
        .image;
    let input = directory.join("input");
    write_file(&input, &package_that_names_itself(RECORDS)).unwrap();

    let told = native_scan(&image, &[], &input).unwrap();
    let told = told["findings"].as_array().unwrap().len();
    assert!(told > REFUSED_FILES, "{told} findings");

    let output = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(&image)
        .arg(&input))
    .unwrap();
    let measured: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let units = measured["work_units"].as_u64().unwrap();
    let instructions = instructions_to_measure_scan(&image, &[input], &directory).unwrap();
    let per_unit = instructions / units;
    println!("{per_unit} instructions a unit of work, {units} units, {told} findings");
    assert!(
        (LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK)
            .contains(&per_unit),
        "{per_unit} instructions a unit of work"
    );
}
