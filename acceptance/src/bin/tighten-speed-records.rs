#![forbid(unsafe_code)]

use std::fs;
use std::process::ExitCode;

use acceptance::program_cost::{BEST_PROGRAM_COST_RECORD, measured_program_cost};
use acceptance::scan_speed::{BEST_MEASURED_RECORD, measured_scan_speed, this_architecture};
use acceptance::small_object_cost::{BEST_SMALL_OBJECT_RECORD, measured_small_object_cost};
use acceptance::speed_records::{lowered_record, rounded_count};
use acceptance::{Failure, Outcome, official_image, workspace_root};

fn main() -> ExitCode {
    match tighten_every_record() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(reason)) => {
            eprintln!("tighten-speed-records: {reason}");
            ExitCode::FAILURE
        }
    }
}

fn tighten_every_record() -> Outcome<()> {
    let official = official_image()?;
    let per_mebibyte = measured_scan_speed(&official.image)?
        .into_iter()
        .map(|measured| {
            Ok((
                measured.kind,
                rounded_count(measured.instructions_per_mebibyte)?,
            ))
        })
        .collect::<Outcome<Vec<_>>>()?;
    tighten(BEST_MEASURED_RECORD, &per_mebibyte)?;
    let per_object = measured_small_object_cost(&official.image)?
        .into_iter()
        .map(|measured| {
            Ok((
                measured.kind,
                rounded_count(measured.instructions_per_object)?,
            ))
        })
        .collect::<Outcome<Vec<_>>>()?;
    tighten(BEST_SMALL_OBJECT_RECORD, &per_object)?;
    let per_program_work = measured_program_cost()?
        .into_iter()
        .map(|measured| (measured.kind.to_owned(), measured.instructions))
        .collect::<Vec<_>>();
    tighten(BEST_PROGRAM_COST_RECORD, &per_program_work)
}

fn tighten(record: &str, measured: &[(String, u64)]) -> Outcome<()> {
    let path = workspace_root().join(record);
    let lowered = lowered_record(&fs::read_to_string(&path)?, this_architecture(), measured)?;
    if lowered.lowerings.is_empty() {
        println!("{record}: no {} figure measured lower", this_architecture());
        return Ok(());
    }
    fs::write(&path, &lowered.text)?;
    for lowering in &lowered.lowerings {
        println!(
            "{record}: {} {} lowered from {} to {}",
            this_architecture(),
            lowering.kind,
            lowering.from,
            lowering.to
        );
    }
    Ok(())
}
