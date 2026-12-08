#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar_formats::{ProgramBounds, RunEnd, SUBSIGNATURE_FACTS, TriggerFacts, run_program};
use debar_image::Image;
use debar_platform::command_line::arguments;
use debar_platform::filesystem::{read_file, regular_files_in};
use debar_platform::mapped_file::MappedFile;

const PROGRAM_INSTRUCTIONS: u64 = 3_200_000_000;
const PROGRAM_STATE: u64 = 1 << 20;

fn main() -> ExitCode {
    let given: Vec<PathBuf> = arguments().into_iter().map(PathBuf::from).collect();
    let [image, inputs] = given.as_slice() else {
        eprintln!(
            "usage: program_runs IMAGE INPUTS\n  Runs each runnable signature program in IMAGE on every PROGRAM.N.input in INPUTS,\n  with the trigger facts in PROGRAM.N.facts, and compares its detection with PROGRAM.N.expected."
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

fn compare(image: &Path, inputs: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let mapped = MappedFile::open(image)?;
    let image = Image::open(mapped.bytes())?;
    let programs = image
        .signature_programs()?
        .ok_or("the image holds no programs")?;
    let mut bodies = BTreeMap::new();
    for program in programs.programs() {
        let program = program.map_err(|_| "a malformed program record")?;
        if let Some(body) = program.body {
            bodies.insert(program.identifier.to_owned(), body);
        }
    }
    let mut every_agrees = true;
    let mut largest: BTreeMap<String, Largest> = BTreeMap::new();
    let mut files = regular_files_in(inputs)?;
    files.sort();
    for path in files
        .iter()
        .filter(|path| path.extension().is_some_and(|e| e == "input"))
    {
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or("an input with no name")?;
        let program = stem.rsplit_once('.').map_or(stem, |(program, _)| program);
        let Some(body) = bodies.get(program) else {
            println!("{stem}\tnot runnable in this image");
            continue;
        };
        let object = read_file(path)?;
        let (counts, offsets) = facts(&read_file(&path.with_extension("facts"))?)?;
        let expected = String::from_utf8(read_file(&path.with_extension("expected"))?)?;
        let expected = expected.lines().next().unwrap_or("none").trim().to_owned();
        let run = run_program(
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
        let got = match &run.end {
            RunEnd::Finished {
                detection: Some(name),
                ..
            } => String::from_utf8_lossy(name).into_owned(),
            RunEnd::Finished {
                detection: None, ..
            }
            | RunEnd::Fault(_) => "none".to_owned(),
            RunEnd::LimitReached(limit) => format!("limit {limit:?}"),
        };
        let agrees = got == expected;
        every_agrees &= agrees;
        println!(
            "{stem}\t{}\t{got}\texpected {expected}\t{:?}\t{} instructions\t{} state bytes",
            if agrees { "same" } else { "DIFFERENT" },
            run.end,
            run.instructions,
            run.most_state_held
        );
        let entry = largest.entry(program.to_owned()).or_insert(Largest {
            instructions: 0,
            state: 0,
        });
        entry.instructions = entry.instructions.max(run.instructions);
        entry.state = entry.state.max(run.most_state_held);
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

fn facts(text: &[u8]) -> Result<Facts, Box<dyn std::error::Error>> {
    let mut counts = vec![0u32; SUBSIGNATURE_FACTS];
    let mut offsets = vec![None; SUBSIGNATURE_FACTS];
    for line in std::str::from_utf8(text)?.lines() {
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
