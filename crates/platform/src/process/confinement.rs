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
        ruleset
            .restrict_this_process()
            .map_err(failed("apply the filesystem rules"))?;
        Some(version)
    } else {
        missing.push(MissingFilter::FilesystemRules);
        None
    };
    match filter {
        Some(filter) => match filter.install_on_this_process() {
            Ok(()) => {}
            Err(reason) if reason.raw_os_error() == Some(libc::EINVAL) => {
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
