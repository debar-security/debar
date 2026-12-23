#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::hostile_xml_documents::hostile_documents;
use acceptance::xml_document::Language;
use acceptance::{
    instruction_counter, run, scratch_directory, target_directory, workspace_root, write_file,
};

const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 10;
const MEASURED_AT_ONCE: usize = 4;
const BYTES_OF_EACH_DOCUMENT: usize = 64 * 1024;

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
            "xml_reading_cost",
        ])
        .current_dir(workspace_root()))
    .unwrap();
    target_directory()
        .join("release")
        .join("examples")
        .join("xml_reading_cost")
}

fn cost_of_reading(reader: &Path, language: Language, document: &[u8], into: &Path) -> Cost {
    std::fs::create_dir(into).unwrap();
    let input = into.join("document");
    write_file(&input, document).unwrap();
    let profile = into.join("callgrind.out");
    let charged = run(instruction_counter("callgrind")
        .arg("--toggle-collect=*read_alone*")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(reader)
        .arg(format!("{language:?}"))
        .arg(&input))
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
fn reading_an_xml_document_costs_about_what_it_is_charged_whatever_the_document_repeats() {
    let directory = scratch_directory("xml-reading-cost").unwrap();
    let reader = reader_alone();
    let documents = hostile_documents(BYTES_OF_EACH_DOCUMENT);
    let out_of_step = std::sync::Mutex::new(Vec::new());
    let (directory, reader, out_of_step_of_all) = (&directory, &reader, &out_of_step);
    std::thread::scope(|threads| {
        for some in documents.chunks(documents.len().div_ceil(MEASURED_AT_ONCE)) {
            threads.spawn(move || {
                for (language, named, document) in some {
                    let into = directory.join(named.replace(' ', "-"));
                    let Cost {
                        instructions,
                        units,
                    } = cost_of_reading(reader, *language, document, &into);
                    let line = format!(
                        "{language:?}, {named}: {instructions} instructions for {units} units, {} each",
                        instructions.div_euclid(units.max(1))
                    );
                    println!("{line}");
                    let costs = units.saturating_mul(FEWEST_INSTRUCTIONS_FOR_A_UNIT)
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
