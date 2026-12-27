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
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use module_opened_alone::{Meters, each_output_found_behind, read_whole_where_made_again};

fn main() -> ExitCode {
    let given = arguments();
    let asked = match given.as_slice() {
        [file, bytes_ahead] => bytes_ahead
            .to_str()
            .and_then(|bytes_ahead| bytes_ahead.parse().ok())
            .map(|bytes_ahead| (file, bytes_ahead)),
        _ => None,
    };
    let Some((file, bytes_ahead)) = asked else {
        say_if_anyone_listens(
            "usage: installer_reading_cost FILE BYTES-AHEAD\n  Reads what lies behind BYTES-AHEAD bytes of FILE as an NSIS installer by its format\n  module alone, reads each part made again whole, and prints the units of work it charged.",
        );
        return ExitCode::from(2);
    };
    match read_file(Path::new(file)) {
        Ok(file) => read_alone(file, bytes_ahead),
        Err(error) => {
            say_if_anyone_listens(&format!("installer_reading_cost: {error}"));
            ExitCode::FAILURE
        }
    }
}

#[inline(never)]
fn read_alone(file: Vec<u8>, bytes_ahead: usize) -> ExitCode {
    let meters = Meters::allowing(None, None);
    match each_output_found_behind(
        bytes_ahead,
        &NULLSOFT_INSTALLERS,
        ObjectKind::NullsoftInstaller,
        file,
        &meters,
        &mut |output| read_whole_where_made_again(&output),
    ) {
        Ok(_) => match standard_output().write(&format!("{}\n", meters.spent())) {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                say_if_anyone_listens(&format!("installer_reading_cost: {reason}"));
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            say_if_anyone_listens(&format!("installer_reading_cost: {error:?}"));
            ExitCode::FAILURE
        }
    }
}
