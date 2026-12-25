use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::program_cost::{BEST_PROGRAM_COST_RECORD, measured_program_cost};
use crate::scan_speed::{
    BEST_MEASURED_RECORD, BEST_MEASURED_TOLERANCE, as_float, measured_scan_speed,
};
use crate::small_object_cost::{BEST_SMALL_OBJECT_RECORD, measured_small_object_cost};
use crate::{Failure, Outcome, target_directory};

const TOLERANCE_IN_MILLIONTHS: u128 = 20_000;
const MOST_ADDED_ABOVE_IT_IN_MILLIONTHS: u128 = 2_000;
const HIGHEST_WITH_ADDITIONS_IN_MILLIONTHS: u128 = 25_000;
const LEAST_THAT_COUNTS_AS_ADDED_IN_MILLIONTHS: u128 = 1;

#[derive(Debug, PartialEq)]
pub enum AgainstRecord {
    Slower { figure: u64 },
    Within,
    Faster { figure_to_record: u64 },
}

pub fn against_record(measured: f64, record: u64) -> Outcome<AgainstRecord> {
    let figure = rounded_count(measured)?;
    Ok(
        if measured > as_float(record) * (1.0 + BEST_MEASURED_TOLERANCE) {
            AgainstRecord::Slower { figure }
        } else if figure < record {
            AgainstRecord::Faster {
                figure_to_record: figure,
            }
        } else {
            AgainstRecord::Within
        },
    )
}

#[derive(Debug, PartialEq)]
pub struct MainsFigure {
    pub commit: String,
    pub measured: u64,
    pub record: u64,
}

#[must_use]
pub fn mains_speed_path() -> PathBuf {
    target_directory().join("main-speed.json")
}

pub fn mains_figure_here(record: &str, kind: &str) -> Outcome<MainsFigure> {
    let text = fs::read_to_string(mains_speed_path()).map_err(|_| {
        Failure(
            "this run fetched no figures of main, as the runs of checks.yml on GitHub do"
                .to_owned(),
        )
    })?;
    mains_figure(&text, record, kind)
}

pub fn mains_figure(text: &str, record: &str, kind: &str) -> Outcome<MainsFigure> {
    let mains: Value = serde_json::from_str(text)?;
    if let Some(reason) = mains.get("unknown").and_then(Value::as_str) {
        return Err(Failure(reason.to_owned()));
    }
    let figure = ["figures", record, kind]
        .into_iter()
        .try_fold(&mains, |within, name| within.get(name));
    let count = |name| figure?.get(name)?.as_u64();
    match (
        mains.get("commit").and_then(Value::as_str),
        count("measured"),
        count("record"),
    ) {
        (Some(commit), Some(measured), Some(record @ 1..)) => Ok(MainsFigure {
            commit: commit.to_owned(),
            measured,
            record,
        }),
        _ => Err(Failure(format!(
            "main's run measured no {kind} for {record}"
        ))),
    }
}

pub fn above_the_ceiling(
    figure: u64,
    record: u64,
    main: Outcome<MainsFigure>,
) -> Result<String, String> {
    let stands = format!(
        "{figure} is {:.3} % above its record, {record}",
        percent_of(record, figure, record)
    );
    let main = main.map_err(|Failure(reason)| {
        format!("{stands}; at most 2 % passes, since what main stood at is not known: {reason}")
    })?;
    let compared = format!(
        "{stands}; main already stood {:.3} % above its own, {}, at {}, and this change adds {:.3} %",
        percent_of(main.record, main.measured, main.record),
        main.record,
        main.commit,
        percent_of(record, figure, main.measured)
    );
    match refusal(figure, record, &main) {
        Some(reason) => Err(format!("{compared}: {reason}")),
        None => Ok(compared),
    }
}

fn refusal(figure: u64, record: u64, main: &MainsFigure) -> Option<&'static str> {
    let above =
        |more: u64, less: u64| u128::from(more.saturating_sub(less)).saturating_mul(1_000_000);
    let share = |millionths: u128| u128::from(record).saturating_mul(millionths);
    if main.record != record {
        Some("it alters the record, so at most 2 % passes")
    } else if above(main.measured, record) <= share(TOLERANCE_IN_MILLIONTHS) {
        Some("main stood within 2 %, so at most 2 % passes")
    } else if above(figure, main.measured) < share(LEAST_THAT_COUNTS_AS_ADDED_IN_MILLIONTHS) {
        None
    } else if above(figure, record) > share(HIGHEST_WITH_ADDITIONS_IN_MILLIONTHS) {
        Some("nothing that adds may stand above 2.5 %")
    } else if above(figure, main.measured) > share(MOST_ADDED_ABOVE_IT_IN_MILLIONTHS) {
        Some("above 2 % a change may add at most 0.2 %")
    } else {
        None
    }
}

fn percent_of(record: u64, figure: u64, from: u64) -> f64 {
    (as_float(figure) - as_float(from)) * 100.0 / as_float(record)
}

pub type FiguresByRecord = Vec<(&'static str, Vec<(String, u64)>)>;

pub fn every_measured_speed(image: &Path) -> Outcome<FiguresByRecord> {
    let per_mebibyte = measured_scan_speed(image)?
        .into_iter()
        .map(|measured| {
            Ok((
                measured.kind,
                rounded_count(measured.instructions_per_mebibyte)?,
            ))
        })
        .collect::<Outcome<Vec<_>>>()?;
    let per_object = measured_small_object_cost(image)?
        .into_iter()
        .map(|measured| {
            Ok((
                measured.kind,
                rounded_count(measured.instructions_per_object)?,
            ))
        })
        .collect::<Outcome<Vec<_>>>()?;
    let per_program_work = measured_program_cost()?
        .into_iter()
        .map(|measured| (measured.kind.to_owned(), measured.instructions))
        .collect();
    Ok(vec![
        (BEST_MEASURED_RECORD, per_mebibyte),
        (BEST_SMALL_OBJECT_RECORD, per_object),
        (BEST_PROGRAM_COST_RECORD, per_program_work),
    ])
}

pub fn rounded_count(measured: f64) -> Outcome<u64> {
    format!("{measured:.0}")
        .parse()
        .map_err(|_| Failure(format!("{measured} is not a count of instructions")))
}

#[derive(Debug)]
pub struct Lowering {
    pub kind: String,
    pub from: u64,
    pub to: u64,
}

#[derive(Debug)]
pub struct LoweredRecord {
    pub text: String,
    pub lowerings: Vec<Lowering>,
}

pub fn lowered_record(
    record: &str,
    architecture: &str,
    measured: &[(String, u64)],
) -> Outcome<LoweredRecord> {
    let opening = format!("\"{architecture}\": {{");
    let mut text = String::with_capacity(record.len());
    let mut lowerings = Vec::new();
    let mut found_architecture = false;
    let mut in_architecture = false;
    let mut recorded_kinds = Vec::new();
    for line in record.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.trim_end().ends_with('{') {
            in_architecture = trimmed.starts_with(&opening);
            found_architecture |= in_architecture;
        }
        let figure = figure_on(line).filter(|_| in_architecture);
        if let Some(figure) = &figure {
            recorded_kinds.push(figure.kind);
        }
        match figure.and_then(|figure| lowered_line(&figure, measured)) {
            Some((lowered, lowering)) => {
                text.push_str(&lowered);
                lowerings.push(lowering);
            }
            None => text.push_str(line),
        }
    }
    if !found_architecture {
        return Err(Failure(format!(
            "the record has no figures for {architecture}"
        )));
    }
    if let Some((kind, _)) = measured
        .iter()
        .find(|(kind, _)| !recorded_kinds.contains(&kind.as_str()))
    {
        return Err(Failure(format!(
            "the record has no figure for {kind} on {architecture}"
        )));
    }
    Ok(LoweredRecord { text, lowerings })
}

struct FigureLine<'line> {
    indent: &'line str,
    kind: &'line str,
    recorded: u64,
    after_figure: &'line str,
}

fn figure_on(line: &str) -> Option<FigureLine<'_>> {
    let unindented = line.trim_start();
    let (kind, after_kind) = unindented.strip_prefix('"')?.split_once("\": ")?;
    let figure = after_kind.trim_end_matches(['\n', ',']);
    Some(FigureLine {
        indent: line.get(..line.len().checked_sub(unindented.len())?)?,
        kind,
        recorded: figure.parse().ok()?,
        after_figure: after_kind.strip_prefix(figure)?,
    })
}

fn lowered_line(figure: &FigureLine<'_>, measured: &[(String, u64)]) -> Option<(String, Lowering)> {
    let (_, now) = measured.iter().find(|(kind, _)| kind == figure.kind)?;
    (*now < figure.recorded).then(|| {
        (
            format!(
                "{}\"{}\": {now}{}",
                figure.indent, figure.kind, figure.after_figure
            ),
            Lowering {
                kind: figure.kind.to_owned(),
                from: figure.recorded,
                to: *now,
            },
        )
    })
}
