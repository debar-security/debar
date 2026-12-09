use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::ProcessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingFilter {
    FilesystemRules,
    SystemCallFilter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confinement {
    Whole { filesystem_rules_version: i64 },
    Unconfined { missing: Vec<MissingFilter> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfinementInForce {
    Confined,
    Unconfined,
}

#[derive(Debug, Clone, Copy)]
pub struct ScannerReach<'paths> {
    pub image_directory: &'paths Path,
    pub private_spill_directory: Option<&'paths Path>,
    pub named: &'paths [PathBuf],
}

static IN_FORCE: OnceLock<ConfinementInForce> = OnceLock::new();

const DESCRIPTOR_FOLDERS: [&str; 2] = ["/dev/fd/", "/proc/self/fd/"];

pub fn close_the_inherited_descriptors(named: &[PathBuf]) -> Result<(), ProcessError> {
    let kept: Vec<libc::c_uint> = named
        .iter()
        .filter_map(|path| {
            let path = path.to_str()?;
            DESCRIPTOR_FOLDERS
                .iter()
                .find_map(|folder| path.strip_prefix(folder)?.parse().ok())
        })
        .collect();
    super::inherited_descriptors::close_every_inherited_descriptor_but(&kept).map_err(|reason| {
        ProcessError::Confinement {
            step: "close the descriptors this process inherited",
            reason,
        }
    })
}

#[must_use]
pub fn confinement_in_force() -> ConfinementInForce {
    IN_FORCE
        .get()
        .copied()
        .unwrap_or(ConfinementInForce::Unconfined)
}

fn recorded(confinement: Confinement) -> Confinement {
    let in_force = match confinement {
        Confinement::Whole { .. } => ConfinementInForce::Confined,
        Confinement::Unconfined { .. } => ConfinementInForce::Unconfined,
    };
    let _ = IN_FORCE.set(in_force);
    confinement
}

#[cfg(target_os = "linux")]
mod on_linux {
    use std::io;
    use std::path::Path;

    use super::super::ProcessError;
    use super::super::landlock_ruleset::LandlockRuleset;
    use super::super::no_new_privileges::forbid_new_privileges;
    use super::super::system_call_filter::SystemCallFilter;
    use super::{Confinement, MissingFilter, ScannerReach, recorded};

    const THIS_PROCESS_THREADS: &str = "/proc/self/task";

    pub fn confine_this_process(
        reading: &[&Path],
        writing: &[&Path],
    ) -> Result<Confinement, ProcessError> {
        confine(
            |ruleset| {
                for folder in reading {
                    ruleset
                        .allow_reading_beneath(folder)
                        .map_err(failed("allow reading a folder"))?;
                }
                for folder in writing {
                    ruleset
                        .allow_writing_beneath(folder)
                        .map_err(failed("allow writing a folder"))?;
                }
                Ok(())
            },
            SystemCallFilter::confining_a_compile(std::process::id()),
        )
        .map(recorded)
    }

    pub fn confine_this_scanner(reach: &ScannerReach<'_>) -> Result<Confinement, ProcessError> {
        let _ = crate::threads::cores_available();
        confine(
            |ruleset| {
                unless_absent(ruleset.allow_reading_beneath(reach.image_directory))
                    .map_err(failed("allow reading the image's directory"))?;
                if let Some(private) = reach.private_spill_directory {
                    ruleset
                        .allow_spilling_beneath(private)
                        .map_err(failed("allow spilling into the private spill directory"))?;
                }
                for path in reach.named {
                    unless_absent(ruleset.allow_reading_what_is_at(path))
                        .map_err(failed("allow reading a path named"))?;
                }
                Ok(())
            },
            SystemCallFilter::confining_a_scan(std::process::id()),
        )
        .map(recorded)
    }

    pub fn hide_the_confinement_filters_from_this_process() -> Result<(), ProcessError> {
        let filter = SystemCallFilter::hiding_the_confinement_filters().ok_or(
            ProcessError::Confinement {
                step: "build the filter hiding the confinement filters",
                reason: io::Error::from(io::ErrorKind::Unsupported),
            },
        )?;
        forbid_new_privileges().map_err(failed("forbid new privileges"))?;
        filter
            .install_on_every_thread_of_this_process()
            .map_err(failed("hide the confinement filters"))
    }

    fn unless_absent(outcome: io::Result<()>) -> io::Result<()> {
        match outcome {
            Err(reason)
                if matches!(
                    reason.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                Ok(())
            }
            outcome => outcome,
        }
    }

    fn failed(step: &'static str) -> impl Fn(io::Error) -> ProcessError {
        move |reason| ProcessError::Confinement { step, reason }
    }

    fn confine(
        rules: impl FnOnce(&mut LandlockRuleset) -> Result<(), ProcessError>,
        filter: Option<SystemCallFilter>,
    ) -> Result<Confinement, ProcessError> {
        let threads = threads_in_this_process().map_err(failed("count this process's threads"))?;
        if threads != 1 {
            return Err(ProcessError::ConfinementNeedsOneThread { threads });
        }
        let ruleset = match LandlockRuleset::handling_every_access()
            .map_err(failed("create the filesystem rules"))?
        {
            Some(mut ruleset) => {
                rules(&mut ruleset)?;
                Some(ruleset)
            }
            None => None,
        };
        forbid_new_privileges().map_err(failed("forbid new privileges"))?;
        let mut missing = Vec::new();
        let filesystem_rules_version = if let Some(ruleset) = ruleset {
            let version = ruleset.version();
            ruleset
                .restrict_this_process()
                .map_err(failed("apply the filesystem rules"))?;
            Some(version)
        } else {
            missing.push(MissingFilter::FilesystemRules);
            None
        };
        match filter {
            Some(filter) => match filter.install_on_every_thread_of_this_process() {
                Ok(()) => {}
                Err(reason)
                    if matches!(reason.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) =>
                {
                    missing.push(MissingFilter::SystemCallFilter);
                }
                Err(reason) => return Err(failed("install the system call filter")(reason)),
            },
            None => missing.push(MissingFilter::SystemCallFilter),
        }
        match (filesystem_rules_version, missing.is_empty()) {
            (Some(filesystem_rules_version), true) => Ok(Confinement::Whole {
                filesystem_rules_version,
            }),
            (_, _) => Ok(Confinement::Unconfined { missing }),
        }
    }

    fn threads_in_this_process() -> io::Result<usize> {
        std::fs::read_dir(THIS_PROCESS_THREADS)?.try_fold(0usize, |threads, entry| {
            entry.map(|_| threads.saturating_add(1))
        })
    }
}

#[cfg(target_os = "linux")]
pub use on_linux::{
    confine_this_process, confine_this_scanner, hide_the_confinement_filters_from_this_process,
};

#[cfg(not(target_os = "linux"))]
pub fn confine_this_process(
    _reading: &[&Path],
    _writing: &[&Path],
) -> Result<Confinement, ProcessError> {
    Ok(recorded(nothing_to_confine_with()))
}

#[cfg(not(target_os = "linux"))]
pub fn confine_this_scanner(_reach: &ScannerReach<'_>) -> Result<Confinement, ProcessError> {
    Ok(recorded(nothing_to_confine_with()))
}

#[cfg(not(target_os = "linux"))]
pub fn hide_the_confinement_filters_from_this_process() -> Result<(), ProcessError> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn nothing_to_confine_with() -> Confinement {
    Confinement::Unconfined {
        missing: vec![
            MissingFilter::FilesystemRules,
            MissingFilter::SystemCallFilter,
        ],
    }
}
