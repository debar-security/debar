#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use acceptance::install_shield_hostile::{HostileFile, hostile_files, hostile_marks};
use acceptance::{
    instruction_counter, run, scratch_directory, target_directory, workspace_root, write_file,
};

const FEWER: usize = 256;
const MORE: usize = 640;
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 5;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;
const FEWEST_UNITS_THAT_TELL_A_COST: u64 = 4_000;
const MEASURED_AT_ONCE: usize = 4;

const CONTENTS: [&str; 2] = ["required", "extra"];
const MARKS: [&str; 1] = ["marks"];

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
            "install_shield_cost",
        ])
        .current_dir(workspace_root()))
    .unwrap();
    target_directory()
        .join("release")
        .join("examples")
        .join("install_shield_cost")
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
fn reading_an_installshield_file_is_charged_what_it_costs() {
    each_is_charged_what_it_costs("installshield-work-cost", hostile_files, &CONTENTS);
}

#[test]
fn a_mark_of_an_installshield_setup_is_checked_for_what_it_costs() {
    each_is_charged_what_it_costs("installshield-mark-cost", hostile_marks, &MARKS);
}

fn each_is_charged_what_it_costs(
    test: &str,
    files_of: fn(usize) -> Vec<HostileFile>,
    contents: &[&str],
) {
    let directory = scratch_directory(test).unwrap();
    let example = cost_example();
    let pairs: Vec<_> = files_of(FEWER)
        .into_iter()
        .zip(files_of(MORE))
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
                            contents.iter().map(move |content| {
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
