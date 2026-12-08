use std::path::Path;

use super::ProcessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingFilter {
    FilesystemRules,
    SystemCallFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEnforced {
    TruncatingFilesOutsideTheFolders,
    SignalsToOtherProcesses,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confinement {
    Whole {
        filesystem_rules_version: i64,
    },
    Partial {
        filesystem_rules_version: i64,
        not_enforced: Vec<NotEnforced>,
    },
    Unconfined {
        missing: Vec<MissingFilter>,
    },
}

#[cfg(target_os = "linux")]
pub fn confine_this_process(
    reading: &[&Path],
    writing: &[&Path],
) -> Result<Confinement, ProcessError> {
    use super::landlock_ruleset::LandlockRuleset;
    use super::no_new_privileges::forbid_new_privileges;
    use super::system_call_filter::SystemCallFilter;

    let failed = |step| move |reason| ProcessError::Confinement { step, reason };
    let threads = threads_in_this_process().map_err(failed("count this process's threads"))?;
    if threads != 1 {
        return Err(ProcessError::ConfinementNeedsOneThread { threads });
    }
    let ruleset = match LandlockRuleset::handling_every_access()
        .map_err(failed("create the filesystem rules"))?
    {
        Some(mut ruleset) => {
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
            Some(ruleset)
        }
        None => None,
    };
    let filter = SystemCallFilter::for_this_machine();
    forbid_new_privileges().map_err(failed("forbid new privileges"))?;
    let mut missing = Vec::new();
    let mut not_enforced = Vec::new();
    let filesystem_rules_version = if let Some(ruleset) = ruleset {
        let version = ruleset.version();
        if !ruleset.restricts_truncation() {
            not_enforced.push(NotEnforced::TruncatingFilesOutsideTheFolders);
        }
        if !ruleset.restricts_signals_to_other_processes() {
            not_enforced.push(NotEnforced::SignalsToOtherProcesses);
        }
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
            Err(reason) if matches!(reason.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                missing.push(MissingFilter::SystemCallFilter);
            }
            Err(reason) => return Err(failed("install the system call filter")(reason)),
        },
        None => missing.push(MissingFilter::SystemCallFilter),
    }
    match (
        filesystem_rules_version,
        missing.is_empty(),
        not_enforced.is_empty(),
    ) {
        (Some(filesystem_rules_version), true, true) => Ok(Confinement::Whole {
            filesystem_rules_version,
        }),
        (Some(filesystem_rules_version), true, false) => Ok(Confinement::Partial {
            filesystem_rules_version,
            not_enforced,
        }),
        (_, _, _) => Ok(Confinement::Unconfined { missing }),
    }
}

#[cfg(target_os = "linux")]
fn threads_in_this_process() -> std::io::Result<usize> {
    std::fs::read_dir(THIS_PROCESS_THREADS)?.try_fold(0usize, |threads, entry| {
        entry.map(|_| threads.saturating_add(1))
    })
}

#[cfg(target_os = "linux")]
const THIS_PROCESS_THREADS: &str = "/proc/self/task";

#[cfg(not(target_os = "linux"))]
pub fn confine_this_process(
    _reading: &[&Path],
    _writing: &[&Path],
) -> Result<Confinement, ProcessError> {
    Ok(Confinement::Unconfined {
        missing: vec![
            MissingFilter::FilesystemRules,
            MissingFilter::SystemCallFilter,
        ],
    })
}
