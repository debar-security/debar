use std::path::Path;
use std::process::Command;

use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const PATTERNS: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: f64 = 35.0;
const MOST_FOR_A_UNIT: f64 = 2.0 * INSTRUCTIONS_A_UNIT_STANDS_FOR;

pub struct Shape {
    pub named: &'static str,
    pub document: Vec<u8>,
    pub the_same_objects_stored: Vec<u8>,
    pub least_share_of_what_a_unit_stands_for: f64,
}

fn work_units(image: &Path, input: &Path) -> f64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_f64().unwrap()
}

fn instructions(image: &Path, input: &Path) -> f64 {
    let profile = input.with_extension("callgrind");
    let output = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(["scan", "--confinement.required=false", "--image"])
        .arg(image)
        .arg(input)
        .output()
        .unwrap();
    assert!(!output.stdout.is_empty(), "the scan wrote no result");
    let text = std::fs::read_to_string(&profile).unwrap();
    text.lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

pub fn assert_a_unit_costs_what_it_stands_for(name: &str, file_types: &str, shapes: &[Shape]) {
    let directory = scratch_directory(name).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), file_types.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), PATTERNS.as_bytes()).unwrap();
    let image = compile(&databases, &directory, "cost")
        .unwrap()
        .image
        .clone();
    release_binaries().unwrap();
    let cost = |file: &str, document: &[u8]| {
        let input = directory.join(file);
        write_file(&input, document).unwrap();
        (instructions(&image, &input), work_units(&image, &input))
    };
    let costs: Vec<(&Shape, f64, f64)> = std::thread::scope(|scope| {
        let running: Vec<_> = shapes
            .iter()
            .enumerate()
            .map(|(number, shape)| {
                let cost = &cost;
                scope.spawn(move || {
                    let whole = cost(&format!("hangul{number}"), &shape.document);
                    let without = cost(&format!("stored{number}"), &shape.the_same_objects_stored);
                    (shape, whole.0 - without.0, whole.1 - without.1)
                })
            })
            .collect();
        running
            .into_iter()
            .map(|shape| shape.join().unwrap())
            .collect()
    });
    let mut out_of_bounds = Vec::new();
    for (shape, spent, charged) in costs {
        let named = shape.named;
        let each = spent / charged;
        let least = INSTRUCTIONS_A_UNIT_STANDS_FOR * shape.least_share_of_what_a_unit_stands_for;
        let line = format!(
            "{named}: {each:.1} instructions a unit beyond the objects it holds, {spent} for {charged}"
        );
        println!("{line}");
        let costs_no_more_than_the_objects_stored = spent <= 0.0;
        if !costs_no_more_than_the_objects_stored && !(least..=MOST_FOR_A_UNIT).contains(&each) {
            out_of_bounds.push(line);
        }
    }
    assert_eq!(out_of_bounds, Vec::<String>::new());
}
