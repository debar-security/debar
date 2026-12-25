#![forbid(unsafe_code)]

#[path = "../tests/modules/opened_as_install_shield.rs"]
mod opened_as_install_shield;

use std::error::Error;
use std::path::Path;

use debar_formats::ContentBeingScanned;
use debar_matching::WorkMeter;
use debar_platform::command_line::arguments;
use debar_platform::filesystem::read_file;
use opened_as_install_shield::{marks_checked, opened};

fn main() -> Result<(), Box<dyn Error>> {
    let given = arguments();
    let [content, file] = given.as_slice() else {
        return Err("usage: install_shield_cost required|extra|marks FILE".into());
    };
    let bytes = read_file(Path::new(file))?;
    let work = WorkMeter::unlimited();
    if content == "marks" {
        let held = marks_checked(bytes, &work).map_err(|error| format!("{error:?}"))?;
        println!("{} units for {held} marks that hold", work.spent());
        return Ok(());
    }
    let being_scanned = if content == "required" {
        ContentBeingScanned::Required
    } else {
        ContentBeingScanned::Extra
    };
    let parts = opened(bytes, being_scanned, &work).map_err(|error| format!("{error:?}"))?;
    println!("{} units for {parts} parts", work.spent());
    Ok(())
}
