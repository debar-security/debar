use crate::scan_speed::{BEST_MEASURED_TOLERANCE, as_float};
use crate::{Failure, Outcome};

#[derive(Debug, PartialEq)]
pub enum AgainstRecord {
    Slower { ceiling: f64 },
    Within,
    Faster { figure_to_record: u64 },
}

pub fn against_record(measured: f64, record: u64) -> Outcome<AgainstRecord> {
    let figure = rounded_count(measured)?;
    let ceiling = as_float(record) * (1.0 + BEST_MEASURED_TOLERANCE);
    Ok(if measured > ceiling {
        AgainstRecord::Slower { ceiling }
    } else if figure < record {
        AgainstRecord::Faster {
            figure_to_record: figure,
        }
    } else {
        AgainstRecord::Within
    })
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
