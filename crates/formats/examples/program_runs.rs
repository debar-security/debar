#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar_formats::{ProgramBounds, RunEnd, SUBSIGNATURE_FACTS, TriggerFacts, run_program};
use debar_image::{DECLARED_LENGTH_PREFIX_BYTES, Image, ProgramCode, declared_image_length};
use debar_platform::command_line::{arguments, environment_variables};
use debar_platform::filesystem::{read_file, regular_files_in};
use debar_platform::mapped_file::{
    DEFAULT_COPY_DIRECTORY, DEFAULT_LARGEST_COPIED, DeclaredLength, MappedFile, MappingRules,
    Overlay, SharedFolder,
};
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};

const PROGRAM_WORK: u64 = 1_200_000_000;
const PROGRAM_STATE: u64 = 1 << 20;

fn main() -> ExitCode {
    let given: Vec<PathBuf> = arguments().into_iter().map(PathBuf::from).collect();
    let [image, inputs] = given.as_slice() else {
        say_if_anyone_listens(
            "usage: program_runs IMAGE INPUTS\n  Runs each runnable signature program in IMAGE on every run recorded in INPUTS\n  (PROGRAM.N.runs: the object and trigger facts of each run) and compares each\n  outcome with the one PROGRAM.N.expected records.",
        );
        return ExitCode::from(2);
    };
    match compare(image, inputs) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(reason) => {
            say_if_anyone_listens(&format!("program_runs: {reason}"));
            ExitCode::FAILURE
        }
    }
}

struct Largest {
    work: u64,
    state: u64,
}

fn recorded_runs_in(inputs: &Path) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut files = regular_files_in(inputs)?;
    files.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "runs")
    });
    files.sort();
    Ok(files)
}

fn compare(image: &Path, inputs: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let mapped = mapped_image(image)?;
    let image = Image::open(mapped.bytes())?;
    let programs = image
        .signature_programs()?
        .ok_or("the image holds no programs")?;
    let program_index = programs
        .index()
        .map_err(|_| "a malformed program section")?;
    let bodies: BTreeMap<&str, &ProgramCode<'_>> = program_index
        .programs()
        .filter_map(|program| program.code.as_ref().map(|code| (program.identifier, code)))
        .collect();
    let mut every_agrees = true;
    let mut largest: BTreeMap<String, Largest> = BTreeMap::new();
    for path in &recorded_runs_in(inputs)? {
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or("a runs file with no name")?;
        let program = stem.split_once('.').map_or(stem, |(program, _)| program);
        let identifier = format!("{program}.cbc");
        let Some(body) = bodies.get(identifier.as_str()) else {
            standard_output().write(&format!("{stem}\tnot runnable in this image\n"))?;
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
                program_index.rules(),
                body,
                &object.as_slice(),
                TriggerFacts {
                    counts: &counts,
                    first_offsets: &offsets,
                },
                ProgramBounds {
                    work: PROGRAM_WORK,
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
                RunEnd::Fault(_) | RunEnd::LimitReached(_) | RunEnd::ScanEnded => {
                    "failed".to_owned()
                }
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
            standard_output().write(&format!("{stem} run {}\t{}\t{got}\treference {wanted}\t{:?}\t{} work units\t{} state bytes\n",
                index.saturating_add(1),
                if agrees { "same" } else { "DIFFERENT" },
                result.end,
                result.work,
                result.most_state_held))?;
            let entry = largest
                .entry(identifier.clone())
                .or_insert(Largest { work: 0, state: 0 });
            entry.work = entry.work.max(result.work);
            entry.state = entry.state.max(result.most_state_held);
        }
    }
    standard_output().write("\nprogram\tlargest work units\tlargest state bytes\n")?;
    for (program, most) in &largest {
        standard_output().write(&format!("{program}\t{}\t{}\n", most.work, most.state))?;
    }
    standard_output().write(&format!(
        "\n{} programs run, {} runnable in the image\n",
        largest.len(),
        bodies.len()
    ))?;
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

fn mapped_image(image: &Path) -> Result<MappedFile, Box<dyn std::error::Error>> {
    Ok(MappedFile::open(
        image,
        &MappingRules {
            copy_directory: &image_copy_directory(),
            largest_copied: DEFAULT_LARGEST_COPIED,
            declared_length: DeclaredLength {
                prefix_bytes: DECLARED_LENGTH_PREFIX_BYTES,
                of: declared_image_length,
            },
            overlay: Overlay::Copied,
            shared_folder: SharedFolder::NotDeclared,
        },
    )?)
}

fn image_copy_directory() -> PathBuf {
    environment_variables()
        .into_iter()
        .find(|(name, _)| name == "DEBAR_IMAGE__COPY_DIRECTORY")
        .map_or_else(
            || PathBuf::from(DEFAULT_COPY_DIRECTORY),
            |(_, directory)| PathBuf::from(directory),
        )
}
