#![forbid(unsafe_code)]

#[path = "../tests/modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;

use std::path::Path;
use std::process::ExitCode;

use debar_formats::XAR_ARCHIVES;
use debar_image::ObjectKind;
use debar_platform::command_line::arguments;
use debar_platform::filesystem::read_file;
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use module_opened_alone::{Meters, opened_by};

fn main() -> ExitCode {
    let given = arguments();
    let [file] = given.as_slice() else {
        say_if_anyone_listens(
            "usage: xar_reading_cost FILE\n  Reads FILE as a XAR archive by its format module alone, and prints the units of\n  work it charged.",
        );
        return ExitCode::from(2);
    };
    match read_file(Path::new(file)) {
        Ok(archive) => read_alone(archive),
        Err(error) => {
            say_if_anyone_listens(&format!("xar_reading_cost: {error}"));
            ExitCode::FAILURE
        }
    }
}

#[inline(never)]
fn read_alone(archive: Vec<u8>) -> ExitCode {
    let meters = Meters::allowing(None, None);
    match opened_by(&XAR_ARCHIVES, ObjectKind::Xar, archive, &meters) {
        Ok(_) => match standard_output().write(&format!("{}\n", meters.spent())) {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                say_if_anyone_listens(&format!("xar_reading_cost: {reason}"));
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            say_if_anyone_listens(&format!("xar_reading_cost: {error:?}"));
            ExitCode::FAILURE
        }
    }
}
