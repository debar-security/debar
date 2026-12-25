#![forbid(unsafe_code)]

use std::fs;
use std::process::ExitCode;

use acceptance::scan_speed::best_recorded;
use acceptance::speed_records::{every_measured_speed, mains_speed_path};
use acceptance::{Failure, Outcome, official_image};
use serde_json::{Map, json};

fn main() -> ExitCode {
    match write_every_figure() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(reason)) => {
            eprintln!("measure-main-speed: {reason}");
            ExitCode::FAILURE
        }
    }
}

fn write_every_figure() -> Outcome<()> {
    let mut figures = Map::new();
    for (record, measured) in every_measured_speed(&official_image()?.image)? {
        let mut kinds = Map::new();
        for (kind, measured) in measured {
            let best = best_recorded(record, &kind)?;
            println!("{record}: {kind} {measured}, best recorded {best}");
            kinds.insert(kind, json!({"measured": measured, "record": best}));
        }
        figures.insert(record.to_owned(), kinds.into());
    }
    fs::write(mains_speed_path(), serde_json::to_vec(&figures)?)?;
    Ok(())
}
