use std::ffi::OsString;
use std::path::Path;

use debar_platform::filesystem::PlainFileName;
use debar_platform::process::{HowItEnded, Program, run_to_end};

use crate::UpdateSettings;
use crate::update_error::{ChildWork, UpdateError};

const COMPILER_PROGRAM: &str = "debar-compiler";
const CONFINEMENT_LINE_PREFIX: &str = "debar-compiler: confinement: ";
const CONFINEMENT_REFUSED: i32 = 3;
const CONFINED: &str = "confined";
const PARTLY_CONFINED: &str = "partly confined";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileConfinement {
    Confined,
    PartlyConfined { reported: String },
    Unconfined { reported: String },
}

pub(crate) fn verify_in_a_child(
    folder: &Path,
    into: &Path,
    settings: &UpdateSettings,
) -> Result<CompileConfinement, UpdateError> {
    let arguments: Vec<OsString> = vec![
        "--verify".into(),
        folder.as_os_str().to_owned(),
        "--verified-into".into(),
        into.as_os_str().to_owned(),
    ];
    run_compiler(ChildWork::Verify, arguments, settings)
}

pub(crate) fn compile_in_a_child(
    databases: &[&Path],
    image: &Path,
    account: &Path,
    settings: &UpdateSettings,
) -> Result<CompileConfinement, UpdateError> {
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
    run_compiler(ChildWork::Compile, arguments, settings)
}

fn run_compiler(
    work: ChildWork,
    mut arguments: Vec<OsString>,
    settings: &UpdateSettings,
) -> Result<CompileConfinement, UpdateError> {
    let name = PlainFileName::new(COMPILER_PROGRAM).map_err(UpdateError::CompilerName)?;
    let program = Program::beside_this_program(&name).map_err(UpdateError::Process)?;
    arguments.extend([
        "--most-memory".into(),
        settings.compile_memory.to_string().into(),
        "--confine".into(),
    ]);
    if settings.confinement_required {
        arguments.push("--confinement-required".into());
    }
    let end =
        run_to_end(&program, &arguments, settings.compile_time).map_err(UpdateError::Process)?;
    let error_output = String::from_utf8_lossy(&end.error_output).into_owned();
    match end.how {
        HowItEnded::Exited(0) => Ok(confinement_reported(&error_output)),
        HowItEnded::Exited(CONFINEMENT_REFUSED) if settings.confinement_required => {
            Err(UpdateError::Unconfined { error_output })
        }
        how => Err(UpdateError::ChildFailed {
            work,
            how,
            error_output,
        }),
    }
}

fn confinement_reported(error_output: &str) -> CompileConfinement {
    let reported = error_output
        .lines()
        .find_map(|line| line.strip_prefix(CONFINEMENT_LINE_PREFIX));
    match reported {
        Some(CONFINED) => CompileConfinement::Confined,
        Some(partial) if partial.starts_with(PARTLY_CONFINED) => {
            CompileConfinement::PartlyConfined {
                reported: partial.to_owned(),
            }
        }
        Some(other) => CompileConfinement::Unconfined {
            reported: other.to_owned(),
        },
        None => CompileConfinement::Unconfined {
            reported: "the compiler reported no confinement".to_owned(),
        },
    }
}
