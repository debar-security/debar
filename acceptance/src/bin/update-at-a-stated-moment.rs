#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use debar::update::{UnaccountedImage, update_from_folder_at};
use debar::{EffectiveSettings, GivenSettings, SecondsSinceTheEpoch};

const USAGE: &str = "usage: update-at-a-stated-moment SECONDS FROM [--SCOPE.SETTING=VALUE]...\n  Runs the update as debar update --from does, with SECONDS since 1970-01-01T00:00:00Z in\n  place of the clock's time.";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let ended = match words.as_slice() {
        [seconds, from, settings @ ..] => {
            moment(seconds).and_then(|moment| update(moment, from, settings))
        }
        _ => Err(USAGE.to_owned()),
    };
    match ended {
        Ok(said) => {
            println!("{said}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}

fn moment(seconds: &str) -> Result<i64, String> {
    seconds
        .parse()
        .map_err(|_| format!("{seconds} is no number of seconds"))
}

fn update(moment: i64, from: &str, settings: &[&str]) -> Result<String, String> {
    let command_line = settings
        .iter()
        .map(|setting| {
            setting
                .strip_prefix("--")
                .and_then(|setting| setting.split_once('='))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .ok_or_else(|| format!("{setting} is no setting"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let given = GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    };
    let effective = EffectiveSettings::from_given(&given).map_err(|error| error.to_string())?;
    update_from_folder_at(
        &effective,
        Path::new(from),
        UnaccountedImage::Refuse,
        SecondsSinceTheEpoch(moment),
        &|_warning| {},
    )
    .map(|outcome| format!("{outcome:?}"))
    .map_err(|error| error.to_string())
}
