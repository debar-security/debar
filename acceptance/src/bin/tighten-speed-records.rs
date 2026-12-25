#![forbid(unsafe_code)]

use std::fs;
use std::process::ExitCode;

use acceptance::scan_speed::this_architecture;
use acceptance::speed_records::{every_measured_speed, lowered_record};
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
    for (record, measured) in every_measured_speed(&official_image()?.image)? {
        tighten(record, &measured)?;
    }
    Ok(())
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
