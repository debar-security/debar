#![forbid(unsafe_code)]

#[path = "../tests/modules/opened_by_a_module.rs"]
mod opened_by_a_module;

use std::error::Error;
use std::path::Path;

use debar_formats::{ContentBeingScanned, SYMBIAN_PACKAGES};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::command_line::arguments;
use debar_platform::filesystem::read_file;
use debar_platform::standard_streams::standard_output;
use opened_by_a_module::opened_by;

fn main() -> Result<(), Box<dyn Error>> {
    let given = arguments();
    let [content, file] = given.as_slice() else {
        return Err("usage: symbian_cost required|extra FILE".into());
    };
    let being_scanned = if content == "required" {
        ContentBeingScanned::Required
    } else {
        ContentBeingScanned::Extra
    };
    let file = read_file(Path::new(file))?;
    let work = WorkMeter::unlimited();
    let parts = opened_by(
        &SYMBIAN_PACKAGES,
        ObjectKind::SymbianInstaller,
        file,
        being_scanned,
        &work,
        None,
    )
    .map_err(|error| format!("{error:?}"))?;
    standard_output().write(&format!("{} units for {parts} parts\n", work.spent()))?;
    Ok(())
}
