#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar_formats::{ProgramBounds, RunEnd, SUBSIGNATURE_FACTS, TriggerFacts, run_program};
use debar_image::{BodyView, Image, SignaturePrograms};
use debar_platform::command_line::arguments;
use debar_platform::filesystem::{read_file, regular_files_in};
use debar_platform::mapped_file::MappedFile;

const PROGRAM_INSTRUCTIONS: u64 = 3_200_000_000;
const PROGRAM_STATE: u64 = 1 << 20;

fn main() -> ExitCode {
    let given: Vec<PathBuf> = arguments().into_iter().map(PathBuf::from).collect();
    let [image, inputs] = given.as_slice() else {
        eprintln!(
            "usage: program_runs IMAGE INPUTS\n  Runs each runnable signature program in IMAGE on every run recorded in INPUTS\n  (PROGRAM.N.runs: the object and trigger facts of each run) and compares each\n  outcome with the one PROGRAM.N.expected records."
        );
        return ExitCode::from(2);
    };
    match compare(image, inputs) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(reason) => {
            eprintln!("program_runs: {reason}");
            ExitCode::FAILURE
        }
    }
}

struct Largest {
    instructions: u64,
    state: u64,
}

fn runnable_bodies<'m>(
    programs: &SignaturePrograms<'m>,
) -> Result<BTreeMap<String, BodyView<'m>>, Box<dyn std::error::Error>> {
    let mut bodies = BTreeMap::new();
    for program in programs.programs() {
        let program = program.map_err(|_| "a malformed program record")?;
        if let Some(body) = program.body {
            bodies.insert(program.identifier.to_owned(), body);
        }
    }
    Ok(bodies)
}

fn compare(image: &Path, inputs: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let mapped = MappedFile::open(image)?;
    let image = Image::open(mapped.bytes())?;
    let programs = image
        .signature_programs()?
        .ok_or("the image holds no programs")?;
    let bodies = runnable_bodies(&programs)?;
    let mut every_agrees = true;
    let mut largest: BTreeMap<String, Largest> = BTreeMap::new();
    let mut files = regular_files_in(inputs)?;
    files.sort();
    for path in files.iter().filter(|path| {
        path.extension()
            .is_some_and(|extension| extension == "runs")
    }) {
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or("a runs file with no name")?;
        let program = stem.split_once('.').map_or(stem, |(program, _)| program);
        let identifier = format!("{program}.cbc");
        let Some(body) = bodies.get(&identifier) else {
            println!("{stem}\tnot runnable in this image");
            continue;
        };
        let expected = String::from_utf8(read_file(&path.with_extension("expected"))?)?;
        let expected: Vec<&str> = expected
            .lines()
            .filter_map(|line| line.strip_prefix("allmatch run "))
            .collect();
        let runs = String::from_utf8(read_file(path)?)?;
        for (index, run) in runs_of(&runs).into_iter().enumerate() {
            let object = if run.object == "input" {
                read_file(&path.with_extension("input"))?
            } else {
                read_file(&inputs.join(run.object))?
            };
            let (counts, offsets) = facts(&run.facts)?;
            let result = run_program(
                programs.rules(),
                body,
                &object.as_slice(),
                TriggerFacts {
                    counts: &counts,
                    first_offsets: &offsets,
                },
                ProgramBounds {
                    instructions: PROGRAM_INSTRUCTIONS,
                    state_bytes: PROGRAM_STATE,
                },
            )?;
            let got = match &result.end {
                RunEnd::Finished {
                    detection: Some(name),
                    ..
                } => format!("found {}", String::from_utf8_lossy(name)),
                RunEnd::Finished {
                    detection: None,
                    result,
                } => format!("returned {result}"),
                RunEnd::Fault(_) | RunEnd::LimitReached(_) => "failed".to_owned(),
            };
            let wanted = expected
                .get(index)
                .and_then(|line| line.split_once(' '))
                .map_or("missing", |(_, outcome)| outcome);
            let agrees = if got == "failed" {
                wanted.starts_with("failed")
            } else {
                got == wanted
            };
            every_agrees &= agrees;
            println!(
                "{stem} run {}\t{}\t{got}\treference {wanted}\t{:?}\t{} instructions\t{} state bytes",
                index.saturating_add(1),
                if agrees { "same" } else { "DIFFERENT" },
                result.end,
                result.instructions,
                result.most_state_held
            );
            let entry = largest.entry(identifier.clone()).or_insert(Largest {
                instructions: 0,
                state: 0,
            });
            entry.instructions = entry.instructions.max(result.instructions);
            entry.state = entry.state.max(result.most_state_held);
        }
    }
    println!("\nprogram\tlargest instructions\tlargest state bytes");
    for (program, most) in &largest {
        println!("{program}\t{}\t{}", most.instructions, most.state);
    }
    println!(
        "\n{} programs run, {} runnable in the image",
        largest.len(),
        bodies.len()
    );
    Ok(every_agrees)
}

type Facts = (Vec<u32>, Vec<Option<u32>>);

struct RecordedRun<'r> {
    object: &'r str,
    facts: String,
}

fn runs_of(text: &str) -> Vec<RecordedRun<'_>> {
    let mut runs: Vec<RecordedRun<'_>> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("run ") {
            let object = rest.split_whitespace().nth(2).unwrap_or("input");
            runs.push(RecordedRun {
                object,
                facts: String::new(),
            });
        } else if let Some(run) = runs.last_mut() {
            run.facts.push_str(line);
            run.facts.push('\n');
        }
    }
    runs
}

fn facts(text: &str) -> Result<Facts, Box<dyn std::error::Error>> {
    let mut counts = vec![0u32; SUBSIGNATURE_FACTS];
    let mut offsets = vec![None; SUBSIGNATURE_FACTS];
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [index, count, offset] = fields.as_slice() else {
            continue;
        };
        let index: usize = index.parse()?;
        if let Some(slot) = counts.get_mut(index) {
            *slot = count.parse()?;
        }
        if let Some(slot) = offsets.get_mut(index) {
            *slot = if *offset == "none" {
                None
            } else {
                Some(offset.parse()?)
            };
        }
    }
    Ok((counts, offsets))
}
