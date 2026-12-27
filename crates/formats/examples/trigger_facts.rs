#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar_formats::{BoundedMemory, RoomForVersionInformation, executable_layout};
use debar_image::{
    DECLARED_LENGTH_PREFIX_BYTES, Image, KindCondition, LogicalOutcome, LogicalSignatureId,
    ObjectKind, SignatureGroup, SignatureProgramId, declared_image_length,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternSettings,
    SubsignatureFacts, UnwantedCategories, VersionInformationNeed, WorkMeter, scan_object,
};
use debar_platform::command_line::{arguments, environment_variables};
use debar_platform::filesystem::{read_file, regular_files_in};
use debar_platform::mapped_file::{
    DEFAULT_COPY_DIRECTORY, DEFAULT_LARGEST_COPIED, DeclaredLength, MappedFile, MappingRules,
    Overlay, SharedFolder,
};
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};

fn main() -> ExitCode {
    let given: Vec<PathBuf> = arguments().into_iter().map(PathBuf::from).collect();
    let [image, inputs] = given.as_slice() else {
        say_if_anyone_listens(
            "usage: trigger_facts IMAGE INPUTS\n  Matches the object of every run recorded in INPUTS (PROGRAM.N.runs) against the\n  trigger of PROGRAM in IMAGE and compares the trigger facts matching gives, each\n  subsignature's count and first start, with the facts the run records.",
        );
        return ExitCode::from(2);
    };
    match compare(image, inputs) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(reason) => {
            say_if_anyone_listens(&format!("trigger_facts: {reason}"));
            ExitCode::FAILURE
        }
    }
}

const RECORDED_SKIPS: &[RecordedSkip] = &[];

struct RecordedSkip {
    program: &'static str,
    why: &'static str,
}

struct Trigger {
    program: SignatureProgramId,
    group: SignatureGroup,
    container: Option<ObjectKind>,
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

fn groups_of(image: &Image<'_>) -> Result<BTreeSet<SignatureGroup>, Box<dyn std::error::Error>> {
    let kinds = image
        .object_kinds()?
        .ok_or("the image describes no kinds")?;
    let mut groups = BTreeSet::new();
    for kind in kinds.described() {
        let kind = kind.map_err(|reason| format!("{reason:?}"))?;
        if let Some(description) = kinds
            .describe(kind)
            .map_err(|reason| format!("{reason:?}"))?
        {
            groups.extend(description.groups());
        }
    }
    Ok(groups)
}

fn trigger_of(
    image: &Image<'_>,
    groups: &BTreeSet<SignatureGroup>,
    identifier: &str,
) -> Result<Option<Trigger>, Box<dyn std::error::Error>> {
    let index = image.program_index().ok_or("the image holds no programs")?;
    for group in groups.iter().copied() {
        let Some(logical) = image.logical_group(group)? else {
            continue;
        };
        for id in 0..logical.signature_count() {
            let record = logical
                .signature(LogicalSignatureId(u32::try_from(id)?))
                .map_err(|reason| format!("{reason:?}"))?;
            let LogicalOutcome::RunProgram(program) = record.outcome else {
                continue;
            };
            if index
                .program(program)
                .is_some_and(|indexed| indexed.identifier == identifier)
            {
                let container = logical
                    .conditions(&record)
                    .map_err(|reason| format!("{reason:?}"))?
                    .and_then(|conditions| conditions.container)
                    .and_then(|container| match container {
                        KindCondition::Kind(kind) => Some(kind),
                        KindCondition::AnyKind => None,
                    });
                return Ok(Some(Trigger {
                    program,
                    group,
                    container,
                }));
            }
        }
    }
    Ok(None)
}

fn kind_matching(
    image: &Image<'_>,
    group: SignatureGroup,
) -> Result<ObjectKind, Box<dyn std::error::Error>> {
    let kinds = image
        .object_kinds()?
        .ok_or("the image describes no kinds")?;
    let mut generic = None;
    for kind in kinds.described() {
        let kind = kind.map_err(|reason| format!("{reason:?}"))?;
        let Some(description) = kinds
            .describe(kind)
            .map_err(|reason| format!("{reason:?}"))?
        else {
            continue;
        };
        let selected: Vec<SignatureGroup> = description.groups().collect();
        if selected == [group] {
            return Ok(kind);
        }
        if selected.first() == Some(&group) || (generic.is_none() && selected.contains(&group)) {
            generic = Some(kind);
        }
    }
    generic.ok_or_else(|| format!("no kind matches group {group:?}").into())
}

fn matched_facts(
    image: &Image<'_>,
    trigger: &Trigger,
    object: &[u8],
    ancestors: &[ObjectKind],
) -> Result<Option<Vec<SubsignatureFacts>>, Box<dyn std::error::Error>> {
    let kind = kind_matching(image, trigger.group)?;
    let bounds = MatchingBounds::DEFAULT;
    let request = PatternRequest {
        selection: GroupSelection::ForKind(kind),
        settings: PatternSettings {
            potentially_unwanted: true,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
            bounds: &bounds,
        },
        object_length: u64::try_from(object.len())?,
        context: ObjectContext {
            ancestors,
            depth: u32::try_from(ancestors.len()).unwrap_or(u32::MAX),
            retyped: false,
        },
        image_fuzzy_hash: None,
    };
    let outcomes = scan_object(
        image,
        request,
        || {
            executable_layout(
                kind,
                &object,
                &WorkMeter::unlimited(),
                VersionInformationNeed::NotWanted,
                &mut RoomForVersionInformation::within(&BoundedMemory::default()),
            )
        },
        object,
    )?;
    Ok(outcomes
        .logical
        .program_triggers()
        .find(|found| found.outcome == LogicalOutcome::RunProgram(trigger.program))
        .map(|found| found.subsignatures.clone()))
}

fn compare(image: &Path, inputs: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let mapped = mapped_image(image)?;
    let image = Image::open(mapped.bytes())?;
    let groups = groups_of(&image)?;
    let mut runs_compared = 0u32;
    let mut runs_agreeing = 0u32;
    let mut inputs_never_run = 0u32;
    let mut inputs_never_triggered = 0u32;
    let mut runs_skipped = 0u32;
    let mut skips_not_recorded = 0u32;
    let recorded_runs = recorded_runs_in(inputs)?;
    if recorded_runs.is_empty() {
        return Err(format!("{} holds no .runs files", inputs.display()).into());
    }
    for path in &recorded_runs {
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or("a runs file with no name")?;
        let program = stem.split_once('.').map_or(stem, |(program, _)| program);
        let runs = String::from_utf8(read_file(path)?)?;
        let runs = runs_of(&runs).map_err(|reason| format!("{}: {reason}", path.display()))?;
        let Some(trigger) = trigger_of(&image, &groups, &format!("{program}.cbc"))? else {
            let recorded = RECORDED_SKIPS.iter().find(|skip| skip.program == program);
            let skipped = u32::try_from(runs.len().max(1))?;
            runs_skipped = runs_skipped.saturating_add(skipped);
            if let Some(skip) = recorded {
                standard_output().write(&format!(
                    "{stem}\tskipped, no trigger in this image: {}\n",
                    skip.why
                ))?;
            } else {
                skips_not_recorded = skips_not_recorded.saturating_add(skipped);
                standard_output().write(&format!(
                    "{stem}\tSKIPPED: no trigger in this image, and no recorded exception\n"
                ))?;
            }
            continue;
        };
        if runs.is_empty() {
            let input = read_file(&path.with_extension("input"))?;
            let triggered = matched_facts(&image, &trigger, &input, &[])?.is_some();
            inputs_never_run = inputs_never_run.saturating_add(1);
            if !triggered {
                inputs_never_triggered = inputs_never_triggered.saturating_add(1);
            }
            standard_output().write(&format!(
                "{stem} never run\tinput\t{}\n",
                if triggered {
                    "DIFFERENT: triggered"
                } else {
                    "same"
                }
            ))?;
        }
        let ancestors: Vec<ObjectKind> = trigger.container.into_iter().collect();
        for (index, run) in runs.into_iter().enumerate() {
            let object = if run.object == "input" {
                read_file(&path.with_extension("input"))?
            } else {
                read_file(&inputs.join(run.object))?
            };
            let recorded = recorded_facts(&run.facts)
                .map_err(|reason| format!("{}: {reason}", path.display()))?;
            let matched = matched_facts(&image, &trigger, &object, &ancestors)?;
            let agrees = matched.as_ref().is_some_and(|matched| {
                recorded
                    .iter()
                    .all(|(subsignature, facts)| matched.get(*subsignature) == Some(facts))
                    && matched.len() == recorded.len()
            });
            runs_compared = runs_compared.saturating_add(1);
            if agrees {
                runs_agreeing = runs_agreeing.saturating_add(1);
            }
            standard_output().write(&format!(
                "{stem} run {}\t{}\t{}\tmatched {}\trecorded {}\n",
                index.saturating_add(1),
                run.object,
                if agrees { "same" } else { "DIFFERENT" },
                matched.map_or_else(|| "no trigger".to_owned(), |facts| shown(&facts)),
                shown(&recorded.iter().map(|(_, facts)| *facts).collect::<Vec<_>>())
            ))?;
        }
    }
    standard_output().write(&format!("\n{runs_agreeing} of {runs_compared} recorded runs agree\n{inputs_never_triggered} of {inputs_never_run} inputs the program never ran on trigger nothing\n{runs_skipped} runs skipped, {skips_not_recorded} of them with no recorded exception\n"))?;
    Ok(runs_compared > 0
        && runs_agreeing == runs_compared
        && inputs_never_triggered == inputs_never_run
        && skips_not_recorded == 0)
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

fn shown(facts: &[SubsignatureFacts]) -> String {
    facts
        .iter()
        .map(|facts| {
            facts.first_start.map_or_else(
                || format!("{}@none", facts.count),
                |start| format!("{}@{start}", facts.count),
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

struct RecordedRun<'r> {
    object: &'r str,
    facts: String,
}

fn runs_of(text: &str) -> Result<Vec<RecordedRun<'_>>, String> {
    let mut runs: Vec<RecordedRun<'_>> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let number = number.saturating_add(1);
        if line.trim().is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("run ") {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let [run, "object", object, "size", size] = fields.as_slice() else {
                return Err(format!(
                    "line {number} is not `run K object NAME size BYTES`: {line}"
                ));
            };
            run.parse::<u32>()
                .map_err(|_| format!("line {number} has no run number: {line}"))?;
            size.parse::<u64>()
                .map_err(|_| format!("line {number} has no object size: {line}"))?;
            runs.push(RecordedRun {
                object,
                facts: String::new(),
            });
        } else if let Some(run) = runs.last_mut() {
            run.facts.push_str(line);
            run.facts.push('\n');
        } else {
            return Err(format!("line {number} comes before any run: {line}"));
        }
    }
    Ok(runs)
}

fn recorded_facts(text: &str) -> Result<Vec<(usize, SubsignatureFacts)>, String> {
    let mut recorded = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [index, count, offset] = fields.as_slice() else {
            return Err(format!(
                "a fact line is not `INDEX COUNT FIRST_OFFSET`: {line}"
            ));
        };
        let malformed = |_| format!("a fact line does not parse: {line}");
        recorded.push((
            index.parse().map_err(malformed)?,
            SubsignatureFacts {
                count: count.parse().map_err(malformed)?,
                first_start: if *offset == "none" {
                    None
                } else {
                    Some(offset.parse().map_err(malformed)?)
                },
            },
        ));
    }
    Ok(recorded)
}
