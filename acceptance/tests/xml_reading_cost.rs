#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;
use std::process::Command;

use acceptance::hostile_xml_documents::hostile_documents;
use acceptance::xml_document::{LANGUAGES, file_types};
use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const MOST_INSTRUCTIONS_FOR_A_UNIT: u64 = 70;
const FEWEST_INSTRUCTIONS_FOR_A_UNIT: u64 = 10;
const SHAPES_WHOSE_COST_IS_SCANNING_THE_MANY_FILES_THEY_HOLD: [&str; 4] = [
    "content between comments",
    "elements inside content",
    "raw content between comments",
    "small chunks",
];
const READING_ALONE: &str = "--toggle-collect=*EmbeddedContent*PartSource*next*";
const MEASURED_AT_ONCE: usize = 4;
const BYTES_OF_EACH_DOCUMENT: usize = 64 * 1024;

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

fn instructions_to_scan(image: &Path, input: &Path, into: &Path, counted: &[&str]) -> u64 {
    let profile = into.join("callgrind.out");
    run(instruction_counter("callgrind")
        .args(counted)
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
fn reading_an_xml_document_costs_about_what_it_is_charged_whatever_the_document_repeats() {
    let directory = scratch_directory("xml-reading-cost").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), file_types().as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "xml-reading-cost").unwrap();
    let measured = |named: &str, document: &[u8]| {
        let its_own = directory.join(named.replace(' ', "-"));
        std::fs::create_dir(&its_own).unwrap();
        let input = its_own.join("document");
        write_file(&input, document).unwrap();
        let counted: &[&str] =
            if SHAPES_WHOSE_COST_IS_SCANNING_THE_MANY_FILES_THEY_HOLD.contains(&named) {
                &[READING_ALONE]
            } else {
                &[]
            };
        (
            instructions_to_scan(&compiled.image, &input, &its_own, counted),
            units_to_scan(&compiled.image, &input),
        )
    };
    let empty = LANGUAGES.map(|language| {
        let (started, charged) = measured(&format!("{language:?}"), &language.document(""));
        (language, started, charged)
    });
    let documents = hostile_documents(BYTES_OF_EACH_DOCUMENT);
    let out_of_step = std::sync::Mutex::new(Vec::new());
    let (measured, empty, out_of_step_of_all) = (&measured, &empty, &out_of_step);
    std::thread::scope(|threads| {
        for some in documents.chunks(documents.len().div_ceil(MEASURED_AT_ONCE)) {
            threads.spawn(move || {
                for (language, named, document) in some {
                    let (_, started, charged_to_start) =
                        empty.iter().find(|(of, ..)| of == language).unwrap();
                    let (spent, charged) = measured(named, document);
                    let spent =
                        if SHAPES_WHOSE_COST_IS_SCANNING_THE_MANY_FILES_THEY_HOLD.contains(named) {
                            spent
                        } else {
                            spent.saturating_sub(*started)
                        };
                    let charged = charged.saturating_sub(*charged_to_start).max(1);
                    let line = format!(
                        "{language:?}, {named}: {spent} instructions for {charged} units, {} each",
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
