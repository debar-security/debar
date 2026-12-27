use std::ffi::OsString;
use std::fmt;
use std::path::Path;

use debar_platform::filesystem::PlainFileName;
use debar_platform::process::{HowItEnded, Program, run_to_end};

use crate::UpdateSettings;
use crate::update_error::UpdateError;

const COMPILER_PROGRAM: &str = "debar-compiler";
const COMPILER_LINE_PREFIX: &str = "debar-compiler: ";
const CONFINEMENT_LINE_PREFIX: &str = "debar-compiler: confinement: ";
const INDICATORS_LINE_PREFIX: &str = "debar-compiler: indicators: ";
const WARNING_LINE_PREFIX: &str = "debar-compiler: warning: ";
const NEVER_RUN_LINE_PREFIX: &str = "debar-compiler: only programs that never run: ";
const OUTPUTS_LEFT_LINE_PREFIX: &str =
    "debar-compiler: its unfinished outputs are left for whoever ran it to remove: ";
const CONFINEMENT_REFUSED: i32 = 3;
const LARGER_THAN_ALLOWED: i32 = 4;
const CONFINED: &str = "confined";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileConfinement {
    Confined,
    Unconfined { reported: String },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CompilerReport {
    pub(crate) confinement: CompileConfinement,
    pub(crate) indicators_not_read: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) only_programs_that_never_run: Vec<String>,
}

#[derive(Debug)]
pub enum CompileFailure {
    ChildFailed {
        how: HowItEnded,
        error_output: String,
    },
    Unconfined {
        error_output: String,
    },
    ImageLargerThanAllowed {
        most_bytes: u64,
        error_output: String,
    },
}

impl fmt::Display for CompileFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (failure, error_output) = match self {
            Self::ChildFailed { how, error_output } => (
                match how {
                    HowItEnded::Exited(code) => format!("the compiler ended with {code}"),
                    HowItEnded::EndedBySignal(signal) => format!(
                        "the compiler was ended by signal {signal}, as an allocation past update.compile-memory ends it"
                    ),
                    HowItEnded::OutOfTime => {
                        "the compiler ran past update.compile-time and was ended".to_owned()
                    }
                },
                error_output,
            ),
            Self::Unconfined { error_output } => (
                "the compiler could not be confined and confinement.required is on".to_owned(),
                error_output,
            ),
            Self::ImageLargerThanAllowed {
                most_bytes,
                error_output,
            } => (
                format!("the compiled image is larger than update.image-size, {most_bytes} bytes"),
                error_output,
            ),
        };
        write!(
            formatter,
            "{failure}: {}",
            what_the_compiler_said(error_output)
        )
    }
}

fn what_the_compiler_said(error_output: &str) -> String {
    let said: Vec<&str> = error_output
        .lines()
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with(OUTPUTS_LEFT_LINE_PREFIX)
                && line.strip_prefix(CONFINEMENT_LINE_PREFIX) != Some(CONFINED)
        })
        .map(|line| line.strip_prefix(COMPILER_LINE_PREFIX).unwrap_or(line))
        .collect();
    said.join("; ")
}

pub(crate) fn compile_in_a_child(
    databases: &[&Path],
    image: &Path,
    account: &Path,
    settings: &UpdateSettings,
) -> Result<CompilerReport, UpdateError> {
    let mut arguments: Vec<OsString> = Vec::new();
    for folder in databases {
        arguments.push("--databases".into());
        arguments.push(folder.as_os_str().to_owned());
    }
    arguments.extend([
        "--image".into(),
        image.as_os_str().to_owned(),
        "--account".into(),
        account.as_os_str().to_owned(),
    ]);
    run_compiler(arguments, settings)
}

fn run_compiler(
    mut arguments: Vec<OsString>,
    settings: &UpdateSettings,
) -> Result<CompilerReport, UpdateError> {
    let name = PlainFileName::new(COMPILER_PROGRAM).map_err(UpdateError::CompilerName)?;
    let program = Program::beside_this_program(&name).map_err(UpdateError::Process)?;
    arguments.extend([
        "--most-memory".into(),
        settings.compile_memory.to_string().into(),
        "--most-file-bytes".into(),
        settings.image_size.to_string().into(),
        "--confine".into(),
    ]);
    arguments.extend(program_proof_arguments(settings));
    if settings.skip_unsupported_signatures {
        arguments.push("--skip-unsupported-signatures".into());
    }
    if settings.expired_database_certificates == crate::ExpiredCertificates::Allow {
        arguments.push("--allow-expired-database-certificates".into());
    }
    if settings.confinement_required {
        arguments.push("--confinement-required".into());
    }
    let end =
        run_to_end(&program, &arguments, settings.compile_time).map_err(UpdateError::Process)?;
    let error_output = String::from_utf8_lossy(&end.error_output).into_owned();
    judged(end.how, error_output, settings)
}

fn program_proof_arguments(settings: &UpdateSettings) -> [OsString; 2] {
    [
        "--program-proof-database-steps".into(),
        settings.program_proof_database_steps.to_string().into(),
    ]
}

fn judged(
    how: HowItEnded,
    error_output: String,
    settings: &UpdateSettings,
) -> Result<CompilerReport, UpdateError> {
    match how {
        HowItEnded::Exited(0) => match confinement_reported(&error_output) {
            CompileConfinement::Unconfined { .. } if settings.confinement_required => {
                Err(UpdateError::Compile(CompileFailure::Unconfined {
                    error_output,
                }))
            }
            confinement => Ok(CompilerReport {
                confinement,
                indicators_not_read: lines_after(INDICATORS_LINE_PREFIX, &error_output),
                warnings: lines_after(WARNING_LINE_PREFIX, &error_output),
                only_programs_that_never_run: whole_lines_after(
                    NEVER_RUN_LINE_PREFIX,
                    &error_output,
                ),
            }),
        },
        HowItEnded::Exited(CONFINEMENT_REFUSED) if settings.confinement_required => {
            Err(UpdateError::Compile(CompileFailure::Unconfined {
                error_output,
            }))
        }
        HowItEnded::Exited(LARGER_THAN_ALLOWED) => Err(UpdateError::Compile(
            CompileFailure::ImageLargerThanAllowed {
                most_bytes: settings.image_size,
                error_output,
            },
        )),
        how => Err(UpdateError::Compile(CompileFailure::ChildFailed {
            how,
            error_output,
        })),
    }
}

fn lines_after(prefix: &str, error_output: &str) -> Vec<String> {
    error_output
        .lines()
        .filter_map(|line| line.strip_prefix(prefix))
        .map(str::to_owned)
        .collect()
}

fn whole_lines_after(prefix: &str, error_output: &str) -> Vec<String> {
    error_output
        .split_inclusive('\n')
        .filter_map(|line| line.strip_suffix('\n')?.strip_prefix(prefix))
        .map(str::to_owned)
        .collect()
}

fn confinement_reported(error_output: &str) -> CompileConfinement {
    let reported = error_output
        .lines()
        .find_map(|line| line.strip_prefix(CONFINEMENT_LINE_PREFIX));
    match reported {
        Some(CONFINED) => CompileConfinement::Confined,
        Some(other) => CompileConfinement::Unconfined {
            reported: other.to_owned(),
        },
        None => CompileConfinement::Unconfined {
            reported: "the compiler reported no confinement".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use super::*;

    fn settings(confinement_required: bool) -> UpdateSettings {
        UpdateSettings {
            image_path: "/nowhere/image".into(),
            directory: "/nowhere".into(),
            own_databases: None,
            minimum_versions: Vec::new(),
            optional_databases: Vec::new(),
            max_age: None,
            compile_memory: 0,
            compile_time: Duration::ZERO,
            download_size: 0,
            download_time: Duration::ZERO,
            image_size: 0,
            keep_previous: 0,
            shared_image_folder: false,
            keep_replaced_images_for: None,
            confinement_required,
            skip_unsupported_signatures: false,
            expired_database_certificates: crate::ExpiredCertificates::Refuse,
            program_proof_database_steps: 1,
        }
    }

    fn reporting(confinement: &str) -> String {
        format!("{CONFINEMENT_LINE_PREFIX}{confinement}\n")
    }

    #[test]
    fn the_compiler_is_given_the_program_proof_bound_by_its_setting() {
        let settings = UpdateSettings {
            program_proof_database_steps: 13,
            ..settings(true)
        };
        let given: Vec<String> = program_proof_arguments(&settings)
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(given, ["--program-proof-database-steps", "13"]);
    }

    #[test]
    fn a_failed_compile_is_told_in_the_compiler_s_words_without_the_files_the_update_removes() {
        let failed = |error_output: &str| {
            CompileFailure::ChildFailed {
                how: HowItEnded::Exited(1),
                error_output: error_output.to_owned(),
            }
            .to_string()
        };
        assert_eq!(
            failed(&format!(
                "{}debar-compiler: own.yara is not supported\n{OUTPUTS_LEFT_LINE_PREFIX}/a, /b\n",
                reporting(CONFINED)
            )),
            "the compiler ended with 1: own.yara is not supported"
        );
        assert_eq!(
            failed(&format!(
                "{}out of memory\n",
                reporting("unconfined, missing it")
            )),
            "the compiler ended with 1: confinement: unconfined, missing it; out of memory"
        );
    }

    #[test]
    fn a_compile_that_ends_well_but_unconfined_is_refused_while_confinement_is_required() {
        for output in [
            reporting("unconfined, missing a system call filter"),
            String::new(),
        ] {
            let judged = judged(HowItEnded::Exited(0), output.clone(), &settings(true));
            assert!(
                matches!(
                    judged,
                    Err(UpdateError::Compile(CompileFailure::Unconfined { .. }))
                ),
                "{output:?}: {judged:?}"
            );
            assert!(matches!(
                judged_with_no_requirement(&output),
                Ok(CompilerReport {
                    confinement: CompileConfinement::Unconfined { .. },
                    ..
                })
            ));
        }
        assert_eq!(
            judged(HowItEnded::Exited(0), reporting(CONFINED), &settings(true))
                .unwrap()
                .confinement,
            CompileConfinement::Confined
        );
    }

    fn judged_with_no_requirement(output: &str) -> Result<CompilerReport, UpdateError> {
        judged(HowItEnded::Exited(0), output.to_owned(), &settings(false))
    }

    #[test]
    fn what_the_compiler_warns_of_and_the_indicators_it_did_not_read_are_passed_on_in_its_words() {
        let said = format!(
            "{}debar-compiler: only programs that never run: own.cbc\ndebar-compiler: own.txt is not read\ndebar-compiler: indicators: own.ioc line 4: a wrong end tag\ndebar-compiler: indicators: no hash of a file is read from b.ioc\ndebar-compiler: warning: not obeyed: own.cbc\ndebar-compiler: only programs that never run: cut.cb",
            reporting(CONFINED)
        );
        assert_eq!(
            judged(HowItEnded::Exited(0), said, &settings(true)).unwrap(),
            CompilerReport {
                confinement: CompileConfinement::Confined,
                indicators_not_read: vec![
                    "own.ioc line 4: a wrong end tag".to_owned(),
                    "no hash of a file is read from b.ioc".to_owned(),
                ],
                warnings: vec!["not obeyed: own.cbc".to_owned()],
                only_programs_that_never_run: vec!["own.cbc".to_owned()],
            }
        );
    }
}
