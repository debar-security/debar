use std::ffi::OsString;
use std::fmt;
use std::path::Path;

use debar_platform::filesystem::PlainFileName;
use debar_platform::process::{HowItEnded, Program, run_to_end};

use crate::UpdateSettings;
use crate::update_error::UpdateError;

const COMPILER_PROGRAM: &str = "debar-compiler";
const CONFINEMENT_LINE_PREFIX: &str = "debar-compiler: confinement: ";
const PUBLISHERS_SIGNATURES_LEFT_OUT_LINE_PREFIX: &str =
    "debar-compiler: the publisher's signatures left out: ";
const CONFINEMENT_REFUSED: i32 = 3;
const LARGER_THAN_ALLOWED: i32 = 4;
const CONFINED: &str = "confined";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileConfinement {
    Confined,
    Unconfined { reported: String },
}

#[derive(Debug)]
pub(crate) struct Compiled {
    pub(crate) confinement: CompileConfinement,
    pub(crate) publishers_signatures_left_out: Option<String>,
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
        write!(formatter, "{failure}: {}", error_output.trim_end())
    }
}

pub(crate) fn compile_in_a_child(
    databases: &[&Path],
    image: &Path,
    account: &Path,
    settings: &UpdateSettings,
) -> Result<Compiled, UpdateError> {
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
) -> Result<Compiled, UpdateError> {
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
    if settings.confinement_required {
        arguments.push("--confinement-required".into());
    }
    let end =
        run_to_end(&program, &arguments, settings.compile_time).map_err(UpdateError::Process)?;
    let error_output = String::from_utf8_lossy(&end.error_output).into_owned();
    let publishers_signatures_left_out = publishers_signatures_left_out(&error_output);
    Ok(Compiled {
        confinement: judged(end.how, error_output, settings)?,
        publishers_signatures_left_out,
    })
}

fn publishers_signatures_left_out(error_output: &str) -> Option<String> {
    error_output
        .lines()
        .find_map(|line| line.strip_prefix(PUBLISHERS_SIGNATURES_LEFT_OUT_LINE_PREFIX))
        .map(str::to_owned)
}

fn program_proof_arguments(settings: &UpdateSettings) -> [OsString; 6] {
    [
        "--program-proof-values".into(),
        settings.program_proof_values.to_string().into(),
        "--program-proof-steps".into(),
        settings.program_proof_steps.to_string().into(),
        "--program-proof-database-steps".into(),
        settings.program_proof_database_steps.to_string().into(),
    ]
}

fn judged(
    how: HowItEnded,
    error_output: String,
    settings: &UpdateSettings,
) -> Result<CompileConfinement, UpdateError> {
    match how {
        HowItEnded::Exited(0) => match confinement_reported(&error_output) {
            CompileConfinement::Unconfined { .. } if settings.confinement_required => {
                Err(UpdateError::Compile(CompileFailure::Unconfined {
                    error_output,
                }))
            }
            confinement => Ok(confinement),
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
            max_age: None,
            compile_memory: 0,
            compile_time: Duration::ZERO,
            download_size: 0,
            disk_space: 0,
            download_time: Duration::ZERO,
            image_size: 0,
            keep_previous: 0,
            shared_image_folder: false,
            keep_replaced_images_for: None,
            confinement_required,
            skip_unsupported_signatures: false,
            program_proof_values: 1,
            program_proof_steps: 1,
            program_proof_database_steps: 1,
        }
    }

    fn reporting(confinement: &str) -> String {
        format!("{CONFINEMENT_LINE_PREFIX}{confinement}\n")
    }

    #[test]
    fn the_compiler_is_given_each_program_proof_bound_by_its_setting() {
        let settings = UpdateSettings {
            program_proof_values: 7,
            program_proof_steps: 11,
            program_proof_database_steps: 13,
            ..settings(true)
        };
        let given: Vec<String> = program_proof_arguments(&settings)
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            given,
            [
                "--program-proof-values",
                "7",
                "--program-proof-steps",
                "11",
                "--program-proof-database-steps",
                "13"
            ]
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
                Ok(CompileConfinement::Unconfined { .. })
            ));
        }
        assert_eq!(
            judged(HowItEnded::Exited(0), reporting(CONFINED), &settings(true)).unwrap(),
            CompileConfinement::Confined
        );
    }

    fn judged_with_no_requirement(output: &str) -> Result<CompileConfinement, UpdateError> {
        judged(HowItEnded::Exited(0), output.to_owned(), &settings(false))
    }
}
