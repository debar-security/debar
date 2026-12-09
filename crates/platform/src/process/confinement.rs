use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::ProcessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingFilter {
    FilesystemRules,
    SystemCallFilter,
    InheritedDescriptorClosing,
    ReadingApartFromSpillAndCopies,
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
    pub spill_directory: &'paths Path,
    pub image_copy_directory: &'paths Path,
    pub private_spill_directory: Option<&'paths Path>,
    pub named: &'paths [PathBuf],
    pub inherited: &'paths InheritedDescriptors,
}

#[derive(Debug)]
pub struct OnlyTheStandardStreams(());

#[derive(Debug)]
pub enum InheritedDescriptors {
    Closed(OnlyTheStandardStreams),
    LeftOpen { reason: String },
}

static IN_FORCE: OnceLock<ConfinementInForce> = OnceLock::new();

const DESCRIPTOR_FOLDERS: [&str; 2] = ["/dev/fd/", "/proc/self/fd/"];

pub fn close_the_inherited_descriptors(
    named: &[PathBuf],
) -> Result<InheritedDescriptors, ProcessError> {
    let kept = descriptors_named(named)?;
    Ok(inherited_closing::closed_or_started_again(&kept))
}

fn descriptors_named(named: &[PathBuf]) -> Result<Vec<libc::c_uint>, ProcessError> {
    let mut kept = Vec::new();
    for path in named {
        let Some(descriptor) = path.to_str().and_then(|text| {
            DESCRIPTOR_FOLDERS
                .iter()
                .find_map(|folder| text.strip_prefix(folder)?.parse::<libc::c_uint>().ok())
        }) else {
            continue;
        };
        match inherited_closing::readable_regular_file(descriptor) {
            Some(true) => kept.push(descriptor),
            Some(false) => {
                return Err(ProcessError::NamedDescriptorRefused { path: path.clone() });
            }
            None => {}
        }
    }
    Ok(kept)
}

fn left_open(step: &str, reason: &std::io::Error) -> InheritedDescriptors {
    InheritedDescriptors::LeftOpen {
        reason: format!("cannot {step}: {reason}"),
    }
}

#[cfg(target_os = "linux")]
mod inherited_closing {
    use std::ffi::OsString;
    use std::io;
    use std::os::unix::process::CommandExt as _;
    use std::path::PathBuf;
    use std::process::Command;

    use super::super::inherited_descriptors::mark_close_on_start_all_but;
    use super::{InheritedDescriptors, OnlyTheStandardStreams, left_open};

    const THIS_PROCESS_DESCRIPTORS: &str = "/proc/self/fd";
    const THIS_PROCESS_DESCRIPTOR_FLAGS: &str = "/proc/self/fdinfo";
    const THIS_PROGRAM: &str = "/proc/self/exe";
    const FIRST_PAST_THE_STANDARD_STREAMS: libc::c_uint = 3;
    const OPEN_FOR: u32 = 0o3;
    const OPEN_FOR_READING_ONLY: u32 = 0o0;
    const CLOSED_ON_START: u32 = 0o2_000_000;

    pub(super) fn closed_or_started_again(kept: &[libc::c_uint]) -> InheritedDescriptors {
        let open = match open_descriptors() {
            Ok(open) => open,
            Err(reason) => return left_open("list this process's descriptors", &reason),
        };
        let others: Vec<libc::c_uint> = open
            .into_iter()
            .filter(|descriptor| {
                *descriptor >= FIRST_PAST_THE_STANDARD_STREAMS && !kept.contains(descriptor)
            })
            .collect();
        if others.is_empty() {
            return InheritedDescriptors::Closed(OnlyTheStandardStreams(()));
        }
        let mut inherited = false;
        for descriptor in &others {
            match flags_of(*descriptor) {
                Ok(flags) => inherited |= flags & CLOSED_ON_START == 0,
                Err(reason) => return left_open("read a descriptor's flags", &reason),
            }
        }
        if !inherited {
            return left_open(
                "close the descriptors open at start",
                &io::Error::other(format!(
                    "{} already marked to close on exec, so starting again would find them open again",
                    descriptor_list(&others)
                )),
            );
        }
        if let Err(reason) = mark_close_on_start_all_but(kept) {
            return left_open("mark the inherited descriptors to close", &reason);
        }
        for descriptor in others {
            match flags_of(descriptor) {
                Ok(flags) if flags & CLOSED_ON_START != 0 => {}
                Ok(_) => {
                    return left_open(
                        "mark the inherited descriptors to close",
                        &io::Error::other(format!("descriptor {descriptor} stays open")),
                    );
                }
                Err(reason) => return left_open("read a descriptor's flags", &reason),
            }
        }
        let mut arguments = std::env::args_os();
        let name = arguments
            .next()
            .unwrap_or_else(|| OsString::from(THIS_PROGRAM));
        let failed = Command::new(THIS_PROGRAM).arg0(name).args(arguments).exec();
        left_open("start this program again without them", &failed)
    }

    fn descriptor_list(descriptors: &[libc::c_uint]) -> String {
        let listed: Vec<String> = descriptors.iter().map(ToString::to_string).collect();
        format!("descriptors {} are", listed.join(", "))
    }

    pub(super) fn readable_regular_file(descriptor: libc::c_uint) -> Option<bool> {
        let named = PathBuf::from(THIS_PROCESS_DESCRIPTORS).join(descriptor.to_string());
        std::fs::symlink_metadata(&named).ok()?;
        let Ok(found) = std::fs::metadata(&named) else {
            return Some(false);
        };
        let kind = found.file_type();
        let read_only =
            flags_of(descriptor).is_ok_and(|flags| flags & OPEN_FOR == OPEN_FOR_READING_ONLY);
        Some(read_only && kind.is_file())
    }

    fn open_descriptors() -> io::Result<Vec<libc::c_uint>> {
        let listed: Vec<libc::c_uint> = std::fs::read_dir(THIS_PROCESS_DESCRIPTORS)?
            .map(|entry| {
                entry.map(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.parse().ok())
                })
            })
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        Ok(listed
            .into_iter()
            .filter(|descriptor| {
                std::fs::symlink_metadata(
                    PathBuf::from(THIS_PROCESS_DESCRIPTORS).join(descriptor.to_string()),
                )
                .is_ok()
            })
            .collect())
    }

    fn flags_of(descriptor: libc::c_uint) -> io::Result<u32> {
        let described = std::fs::read_to_string(
            PathBuf::from(THIS_PROCESS_DESCRIPTOR_FLAGS).join(descriptor.to_string()),
        )?;
        described
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok())
            .ok_or_else(|| io::Error::other(format!("descriptor {descriptor} names no flags")))
    }
}

#[cfg(not(target_os = "linux"))]
mod inherited_closing {
    use super::InheritedDescriptors;

    pub(super) fn closed_or_started_again(_kept: &[libc::c_uint]) -> InheritedDescriptors {
        InheritedDescriptors::LeftOpen {
            reason: "this system offers no way to list a process's descriptors".to_owned(),
        }
    }

    fn descriptor_list(descriptors: &[libc::c_uint]) -> String {
        let listed: Vec<String> = descriptors.iter().map(ToString::to_string).collect();
        format!("descriptors {} are", listed.join(", "))
    }

    pub(super) fn readable_regular_file(_descriptor: libc::c_uint) -> Option<bool> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadingHolds {
    pub read: PathBuf,
    pub held: PathBuf,
}

#[must_use]
pub fn reading_that_holds_the_spill_or_copies(reach: &ScannerReach<'_>) -> Vec<ReadingHolds> {
    let read: Vec<PathBuf> = std::iter::once(reach.image_directory)
        .chain(reach.named.iter().map(PathBuf::as_path))
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .filter(|path| path.is_dir())
        .collect();
    let written: Vec<PathBuf> = [reach.spill_directory, reach.image_copy_directory]
        .into_iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .collect();
    let mut holding = Vec::new();
    for held in &written {
        for read in &read {
            let found = ReadingHolds {
                read: read.clone(),
                held: held.clone(),
            };
            if held.starts_with(read) && !holding.contains(&found) {
                holding.push(found);
            }
        }
    }
    holding
}

fn with_the_layout(confinement: Confinement, reading_holds_them: bool) -> Confinement {
    if !reading_holds_them {
        return confinement;
    }
    match confinement {
        Confinement::Whole { .. } => Confinement::Unconfined {
            missing: vec![MissingFilter::ReadingApartFromSpillAndCopies],
        },
        Confinement::Unconfined { mut missing } => {
            missing.push(MissingFilter::ReadingApartFromSpillAndCopies);
            Confinement::Unconfined { missing }
        }
    }
}

fn with_the_descriptors(confinement: Confinement, inherited: &InheritedDescriptors) -> Confinement {
    match (confinement, inherited) {
        (confinement, InheritedDescriptors::Closed(_)) => confinement,
        (Confinement::Whole { .. }, InheritedDescriptors::LeftOpen { .. }) => {
            Confinement::Unconfined {
                missing: vec![MissingFilter::InheritedDescriptorClosing],
            }
        }
        (Confinement::Unconfined { mut missing }, InheritedDescriptors::LeftOpen { .. }) => {
            missing.push(MissingFilter::InheritedDescriptorClosing);
            Confinement::Unconfined { missing }
        }
    }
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
    use super::{
        Confinement, MissingFilter, ScannerReach, reading_that_holds_the_spill_or_copies, recorded,
        with_the_descriptors, with_the_layout,
    };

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
        let reading_holds_them = !reading_that_holds_the_spill_or_copies(reach).is_empty();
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
                    ruleset
                        .allow_reading_what_is_at(path)
                        .map_err(failed("allow reading a path named"))?;
                }
                Ok(())
            },
            SystemCallFilter::confining_a_scan(std::process::id()),
        )
        .map(|confinement| {
            recorded(with_the_layout(
                with_the_descriptors(confinement, reach.inherited),
                reading_holds_them,
            ))
        })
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
                    if matches!(
                        reason.raw_os_error(),
                        Some(libc::EINVAL | libc::ENOSYS | libc::EPERM | libc::EACCES)
                    ) =>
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
pub fn confine_this_scanner(reach: &ScannerReach<'_>) -> Result<Confinement, ProcessError> {
    Ok(recorded(with_the_layout(
        with_the_descriptors(nothing_to_confine_with(), reach.inherited),
        !reading_that_holds_the_spill_or_copies(reach).is_empty(),
    )))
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
