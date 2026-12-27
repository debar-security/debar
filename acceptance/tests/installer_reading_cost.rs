#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::hostile_nullsoft_installers::{HostileInstaller, hostile_installers};
use acceptance::{
    instruction_counter, run, scratch_directory, target_directory, workspace_root, write_file,
};

const COUNTED_FUNCTION_WITHOUT_ITS_CLOSURES: &str = "installer_reading_cost::read_alone";
const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 9;
const FEWEST_WHERE_INFLATING_COPIES_BYTES: u64 = 4;
const SHAPES_INFLATED_BY_COPYING: [&str; 2] = ["stored", "deflated"];
const MEASURED_AT_ONCE: usize = 4;
const BYTES_OF_EACH_INSTALLER: usize = 64 * 1024;

struct Cost {
    instructions: u64,
    units: u64,
}

fn reader_alone() -> PathBuf {
    run(Command::new(option_env!("CARGO").unwrap_or("cargo"))
        .args([
            "build",
            "--release",
            "--locked",
            "-p",
            "debar-formats",
            "--example",
            "installer_reading_cost",
        ])
        .current_dir(workspace_root()))
    .unwrap();
    target_directory()
        .join("release")
        .join("examples")
        .join("installer_reading_cost")
}

fn cost_of_reading(reader: &Path, installer: &HostileInstaller, into: &Path) -> Cost {
    std::fs::create_dir(into).unwrap();
    let input = into.join("installer");
    write_file(&input, &installer.bytes).unwrap();
    let profile = into.join("callgrind.out");
    let charged = run(instruction_counter("callgrind")
        .arg(format!(
            "--toggle-collect={COUNTED_FUNCTION_WITHOUT_ITS_CLOSURES}"
        ))
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(reader)
        .arg(&input)
        .arg(installer.bytes_ahead.to_string()))
    .unwrap();
    let text = std::fs::read_to_string(&profile).unwrap();
    Cost {
        instructions: text
            .lines()
            .find_map(|line| {
                line.strip_prefix("summary:")
                    .or_else(|| line.strip_prefix("totals:"))
            })
            .and_then(|count| count.trim().parse().ok())
            .unwrap(),
        units: String::from_utf8(charged).unwrap().trim().parse().unwrap(),
    }
}

#[test]
fn reading_an_installer_costs_about_what_it_is_charged_whatever_the_installer_repeats() {
    let directory = scratch_directory("installer-reading-cost").unwrap();
    let reader = reader_alone();
    let installers = hostile_installers(BYTES_OF_EACH_INSTALLER).unwrap();
    let out_of_step = std::sync::Mutex::new(Vec::new());
    let (directory, reader, out_of_step_of_all) = (&directory, &reader, &out_of_step);
    std::thread::scope(|threads| {
        for some in installers.chunks(installers.len().div_ceil(MEASURED_AT_ONCE)) {
            threads.spawn(move || {
                for installer in some {
                    let named = installer.named;
                    let into = directory.join(named.replace(' ', "-"));
                    let Cost {
                        instructions,
                        units,
                    } = cost_of_reading(reader, installer, &into);
                    let line = format!(
                        "{named}: {instructions} instructions for {units} units, {} each",
                        instructions.div_euclid(units.max(1))
                    );
                    println!("{line}");
                    let is_copied = SHAPES_INFLATED_BY_COPYING
                        .iter()
                        .any(|shape| named.contains(shape));
                    let fewest = if is_copied {
                        FEWEST_WHERE_INFLATING_COPIES_BYTES
                    } else {
                        FEWEST_INSTRUCTIONS_FOR_A_UNIT
                    };
                    let costs = units.saturating_mul(fewest)
                        ..=units.saturating_mul(MOST_INSTRUCTIONS_FOR_A_UNIT);
                    if !costs.contains(&instructions) {
                        out_of_step_of_all.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    assert_eq!(out_of_step.into_inner().unwrap(), Vec::<String>::new());
}
