use std::fmt::Write as _;
use std::process::ExitCode;

use debar::Outcome;
use debar::for_the_debar_program::RESULTS_UNWRITABLE;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEnd {
    Finished,
    NoFileLeftToScan,
    ScanFailed,
    ResultsUnwritable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanExit {
    NothingDetected,
    Detected,
    Incomplete,
    NotScanned,
    Refused,
    ResultsUnwritable,
}

impl ScanExit {
    pub const EVERY: [Self; 6] = [
        Self::NothingDetected,
        Self::Detected,
        Self::Incomplete,
        Self::NotScanned,
        Self::Refused,
        Self::ResultsUnwritable,
    ];

    #[must_use]
    pub const fn of_the_worst(worst: Outcome, end: ScanEnd) -> Self {
        match (worst, end) {
            (Outcome::Detected, _) => Self::Detected,
            (_, ScanEnd::ResultsUnwritable) => Self::ResultsUnwritable,
            (_, ScanEnd::ScanFailed)
            | (Outcome::Error, ScanEnd::Finished | ScanEnd::NoFileLeftToScan) => Self::NotScanned,
            (_, ScanEnd::NoFileLeftToScan) | (Outcome::Incomplete, ScanEnd::Finished) => {
                Self::Incomplete
            }
            (Outcome::Clean | Outcome::Skipped, ScanEnd::Finished) => Self::NothingDetected,
        }
    }

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::NothingDetected => 0,
            Self::Detected => 1,
            Self::Incomplete => 2,
            Self::NotScanned => 3,
            Self::Refused => 4,
            Self::ResultsUnwritable => RESULTS_UNWRITABLE,
        }
    }

    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::NothingDetected => {
                "Nothing was detected, and every file scanned was scanned whole and is clean; entries met in a directory may have been skipped."
            }
            Self::Detected => {
                "At least one file is detected, whatever the other files are, even when the results could not all be written."
            }
            Self::Incomplete => {
                "Nothing was detected and no file failed, but at least one is incomplete, with a part left unscanned by a limit, a setting or content Debar does not open; or `walk.exclude` left no file to scan."
            }
            Self::NotScanned => {
                "Nothing was detected, and at least one file could not be scanned and got an error record, or the walk of the paths failed."
            }
            Self::Refused => {
                "Nothing was scanned and no result written: an option could not be read, a setting was refused, no path was given, the image could not be used, this machine cannot hold one scan while `spill.check-at-start` is on, or the scan could not be confined while `confinement.required` is on."
            }
            Self::ResultsUnwritable => {
                "Nothing was detected and the results could not be written, such as to a pipe whose reader closed; the scan stopped there."
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateExit {
    PublishedOrCurrent,
    Refused,
    FinishedWithWarnings,
    WaitingForMirrors,
    OptionsRefused,
    ResultsUnwritable,
}

impl UpdateExit {
    pub const EVERY: [Self; 6] = [
        Self::PublishedOrCurrent,
        Self::Refused,
        Self::FinishedWithWarnings,
        Self::WaitingForMirrors,
        Self::OptionsRefused,
        Self::ResultsUnwritable,
    ];

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::PublishedOrCurrent => 0,
            Self::Refused => 1,
            Self::FinishedWithWarnings => 2,
            Self::WaitingForMirrors => 3,
            Self::OptionsRefused => 4,
            Self::ResultsUnwritable => RESULTS_UNWRITABLE,
        }
    }

    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::PublishedOrCurrent => "It published a new image, or found nothing new.",
            Self::Refused => {
                "The update was refused or failed, and the current image is left as it was."
            }
            Self::FinishedWithWarnings => {
                "It finished with warnings: a step after the publishing rename failed, a mirror failed and a later one served the update, or the new image lacks, or may lack, an own database the one before it had. The image is published or found current, and each warning says what happened."
            }
            Self::WaitingForMirrors => {
                "Every mirror asked to be retried later: nothing is taken, the current image stays, and each mirror is left alone until the time it named."
            }
            Self::OptionsRefused => "The options or settings were refused.",
            Self::ResultsUnwritable => {
                "What the update did could not be written to standard output, after it was done."
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsExit {
    Printed,
    Refused,
    ResultsUnwritable,
}

impl SettingsExit {
    pub const EVERY: [Self; 3] = [Self::Printed, Self::Refused, Self::ResultsUnwritable];

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Printed => 0,
            Self::Refused => 4,
            Self::ResultsUnwritable => RESULTS_UNWRITABLE,
        }
    }

    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Printed => "Every setting was printed.",
            Self::Refused => {
                "An option could not be read or a setting was refused; no settings are printed."
            }
            Self::ResultsUnwritable => "The settings could not be written to standard output.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCodesExit {
    Printed,
    Refused,
    ResultsUnwritable,
}

impl ExitCodesExit {
    pub const EVERY: [Self; 3] = [Self::Printed, Self::Refused, Self::ResultsUnwritable];

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Printed => 0,
            Self::Refused => 4,
            Self::ResultsUnwritable => RESULTS_UNWRITABLE,
        }
    }

    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::Printed => "Every command's exit codes were printed.",
            Self::Refused => "An option could not be read or was refused; nothing is printed.",
            Self::ResultsUnwritable => "The exit codes could not be written to standard output.",
        }
    }
}

impl From<ExitCodesExit> for ExitCode {
    fn from(exit: ExitCodesExit) -> Self {
        Self::from(exit.code())
    }
}

impl From<ScanExit> for ExitCode {
    fn from(exit: ScanExit) -> Self {
        Self::from(exit.code())
    }
}

impl From<UpdateExit> for ExitCode {
    fn from(exit: UpdateExit) -> Self {
        Self::from(exit.code())
    }
}

impl From<SettingsExit> for ExitCode {
    fn from(exit: SettingsExit) -> Self {
        Self::from(exit.code())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Scan,
    Update,
    Settings,
    ExitCodes,
}

impl Command {
    pub const EVERY: [Self; 4] = [Self::Scan, Self::Update, Self::Settings, Self::ExitCodes];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Update => "update",
            Self::Settings => "settings",
            Self::ExitCodes => "exit-codes",
        }
    }

    #[must_use]
    pub fn exit_codes(self) -> Vec<(u8, &'static str)> {
        match self {
            Self::Scan => ScanExit::EVERY
                .iter()
                .map(|exit| (exit.code(), exit.meaning()))
                .collect(),
            Self::Update => UpdateExit::EVERY
                .iter()
                .map(|exit| (exit.code(), exit.meaning()))
                .collect(),
            Self::Settings => SettingsExit::EVERY
                .iter()
                .map(|exit| (exit.code(), exit.meaning()))
                .collect(),
            Self::ExitCodes => ExitCodesExit::EVERY
                .iter()
                .map(|exit| (exit.code(), exit.meaning()))
                .collect(),
        }
    }

    #[must_use]
    pub fn exit_codes_text(self) -> String {
        let mut text = String::from("exit codes:\n");
        for (code, meaning) in self.exit_codes() {
            let _ = writeln!(text, "  {code}  {meaning}");
        }
        text
    }
}

#[must_use]
pub fn every_commands_exit_codes_json() -> String {
    let commands: Vec<Value> = Command::EVERY
        .iter()
        .map(|command| {
            let codes: Vec<Value> = command
                .exit_codes()
                .into_iter()
                .map(|(code, meaning)| json!({ "code": code, "meaning": meaning }))
                .collect();
            json!({ "command": format!("debar {}", command.name()), "exit_codes": codes })
        })
        .collect();
    let mut document = json!({ "commands": commands }).to_string();
    document.push('\n');
    document
}

#[must_use]
pub fn every_commands_exit_codes_text() -> String {
    let mut text = String::new();
    for command in Command::EVERY {
        let _ = writeln!(text, "debar {}", command.name());
        text.push_str(&command.exit_codes_text());
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_detection_exits_one_however_the_scan_ends() {
        for end in [
            ScanEnd::Finished,
            ScanEnd::NoFileLeftToScan,
            ScanEnd::ScanFailed,
            ScanEnd::ResultsUnwritable,
        ] {
            assert_eq!(
                ScanExit::of_the_worst(Outcome::Detected, end),
                ScanExit::Detected
            );
        }
        assert_eq!(
            ScanExit::of_the_worst(Outcome::Clean, ScanEnd::ScanFailed),
            ScanExit::NotScanned
        );
        assert_eq!(
            ScanExit::of_the_worst(Outcome::Incomplete, ScanEnd::ResultsUnwritable),
            ScanExit::ResultsUnwritable
        );
        assert_eq!(
            ScanExit::of_the_worst(Outcome::Error, ScanEnd::Finished),
            ScanExit::NotScanned
        );
        assert_eq!(
            ScanExit::of_the_worst(Outcome::Error, ScanEnd::NoFileLeftToScan),
            ScanExit::NotScanned
        );
        assert_eq!(
            ScanExit::of_the_worst(Outcome::Skipped, ScanEnd::NoFileLeftToScan),
            ScanExit::Incomplete
        );
        assert_eq!(
            ScanExit::of_the_worst(Outcome::Skipped, ScanEnd::Finished),
            ScanExit::NothingDetected
        );
    }

    #[test]
    fn no_command_gives_two_meanings_one_code() {
        for command in Command::EVERY {
            let mut codes: Vec<u8> = command.exit_codes().iter().map(|(code, _)| *code).collect();
            let listed = codes.len();
            codes.sort_unstable();
            codes.dedup();
            assert_eq!(codes.len(), listed, "{}", command.name());
        }
    }

    #[test]
    fn a_refusal_exits_four_in_every_command() {
        assert_eq!(ScanExit::Refused.code(), SettingsExit::Refused.code());
        assert_eq!(
            UpdateExit::OptionsRefused.code(),
            SettingsExit::Refused.code()
        );
        assert_eq!(ExitCodesExit::Refused.code(), SettingsExit::Refused.code());
    }
}
