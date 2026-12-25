#![forbid(unsafe_code)]

#[path = "../tests/modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;

use std::path::Path;
use std::process::ExitCode;

use debar_formats::NULLSOFT_INSTALLERS;
use debar_image::ObjectKind;
use debar_platform::command_line::arguments;
use debar_platform::filesystem::read_file;
use module_opened_alone::{Meters, opened_by};

fn main() -> ExitCode {
    let given = arguments();
    let [file] = given.as_slice() else {
        eprintln!(
            "usage: installer_reading_cost FILE\n  Reads FILE as an NSIS installer by its format module alone, and prints the units of\n  work it charged."
        );
        return ExitCode::from(2);
    };
    match read_file(Path::new(file)) {
        Ok(installer) => read_alone(installer),
        Err(error) => {
            eprintln!("installer_reading_cost: {error}");
            ExitCode::FAILURE
        }
    }
}

#[inline(never)]
fn read_alone(installer: Vec<u8>) -> ExitCode {
    let meters = Meters::allowing(None, None);
    match opened_by(
        &NULLSOFT_INSTALLERS,
        ObjectKind::NullsoftInstaller,
        installer,
        &meters,
    ) {
        Ok(_) => {
            println!("{}", meters.spent());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("installer_reading_cost: {error:?}");
            ExitCode::FAILURE
        }
    }
}
