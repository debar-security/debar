use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use super::ProcessError;
use crate::mapped_file::MappingPlace;
use crate::spill::PrivateSpillDirectory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionsRefused {
    ThoseThatMayWait,
    StatxAsNotExisting,
    StatxAsNotPermitted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingFilter {
    FilesystemRules,
    SystemCallFilter,
    InheritedDescriptorClosing,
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
    pub image_place: &'paths MappingPlace,
    pub private_spill_directory: Option<&'paths PrivateSpillDirectory>,
    pub named: &'paths [PathBuf],
    pub inherited: &'paths InheritedDescriptors,
    pub confinement_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhenTheFilterIsRefused {
    Fail,
    CountItMissing,
}

#[derive(Debug)]
pub struct OnlyTheStandardStreams(());

#[derive(Debug)]
pub enum InheritedDescriptors {
    Closed(OnlyTheStandardStreams),
    LeftOpen { reason: String },
}

static LATEST_CONFINEMENT_WHOLE: AtomicBool = AtomicBool::new(false);
static MAKING_DIRECTORIES_REFUSED: AtomicBool = AtomicBool::new(false);

#[must_use]
pub(crate) fn making_directories_refused() -> bool {
    MAKING_DIRECTORIES_REFUSED.load(Ordering::SeqCst)
}

fn a_filter_refusing_to_make_directories_installed() {
    MAKING_DIRECTORIES_REFUSED.store(true, Ordering::SeqCst);
}

const DESCRIPTOR_FOLDERS: [&str; 2] = ["/dev/fd", "/proc/self/fd"];

pub fn close_the_inherited_descriptors(
    named: &[PathBuf],
) -> Result<InheritedDescriptors, ProcessError> {
    let kept = descriptors_named(named)?;
    Ok(inherited_closing::closed_or_started_again(&kept))
}

fn descriptor_named_by(path: &Path) -> Option<libc::c_uint> {
    let folder = path.parent()?;
    if !DESCRIPTOR_FOLDERS
        .iter()
        .any(|descriptors| folder == Path::new(descriptors))
    {
        return None;
    }
    let number = path.file_name()?.to_str()?;
    let as_the_system_writes_it = !number.is_empty()
        && number.bytes().all(|digit| digit.is_ascii_digit())
        && (number == "0" || !number.starts_with('0'));
    if as_the_system_writes_it {
        number.parse().ok()
    } else {
        None
    }
}

fn descriptors_named(named: &[PathBuf]) -> Result<Vec<libc::c_uint>, ProcessError> {
    let mut kept = Vec::new();
    for path in named {
        let Some(descriptor) = descriptor_named_by(path) else {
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
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Seek as _, SeekFrom};
    use std::os::unix::process::CommandExt as _;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use super::super::inherited_descriptors::mark_close_on_start_all_but;
    use super::{InheritedDescriptors, OnlyTheStandardStreams, left_open};

    const THIS_PROCESS_DESCRIPTORS: &str = "/proc/self/fd";
    const THIS_PROCESS_DESCRIPTOR_FLAGS: &str = "/proc/self/fdinfo";
    const THIS_PROGRAM: &str = "/proc/self/exe";
    const THIS_PROCESS_MAPPINGS: &str = "/proc/self/maps";
    const THIS_PROCESS_START_VALUES: &str = "/proc/self/auxv";
    static IN_THE_PROGRAM_RUNNING: [u8; 1] = [1];
    const FIRST_PAST_THE_STANDARD_STREAMS: libc::c_uint = 3;
    const OPEN_FOR: libc::c_int = libc::O_ACCMODE;
    const OPEN_FOR_READING_ONLY: libc::c_int = libc::O_RDONLY;
    const OPEN_FOR_READING_AND_WRITING: libc::c_int = libc::O_RDWR;
    const CLOSED_ON_START: libc::c_int = libc::O_CLOEXEC;
    const ONLY_A_PLACE: libc::c_int = libc::O_PATH;
    const STANDARD_INPUT: libc::c_uint = 0;
    const STARTED_AGAIN: &str = "DEBAR_STARTED_AGAIN_WITHOUT_INHERITED_DESCRIPTORS";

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
        let input_reopened = match standard_input_for_reading_only() {
            Ok(reopened) => reopened,
            Err(reason) => {
                return left_open("reopen standard input for reading only", &reason);
            }
        };
        if others.is_empty() && input_reopened.is_none() {
            return InheritedDescriptors::Closed(OnlyTheStandardStreams(()));
        }
        match this_program_is_the_one_running() {
            Ok(true) => {}
            Ok(false) => {
                return left_open(
                    "close the descriptors open at start",
                    &io::Error::other(format!(
                        "{THIS_PROGRAM} is not the program running, as when a dynamic loader started it, so starting it again would start another program"
                    )),
                );
            }
            Err(reason) => return left_open("tell which program is running", &reason),
        }
        if started_again_already() {
            let found_again = if others.is_empty() {
                "standard input is open for writing again after starting once with it given for reading only".to_owned()
            } else {
                format!(
                    "{} open again after starting once without them, so something opens them at every start",
                    descriptor_list(&others)
                )
            };
            return left_open(
                "close the descriptors open at start",
                &io::Error::other(found_again),
            );
        }
        let mut inherited = input_reopened.is_some();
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
        let mut again = Command::new(THIS_PROGRAM);
        again
            .arg0(name)
            .args(arguments)
            .env(STARTED_AGAIN, std::process::id().to_string());
        if let Some(input) = input_reopened {
            again.stdin(input);
        }
        let failed = again.exec();
        left_open("start this program again without them", &failed)
    }

    fn started_again_already() -> bool {
        std::env::var_os(STARTED_AGAIN)
            .is_some_and(|process| process == OsStr::new(&std::process::id().to_string()))
    }

    fn standard_input_for_reading_only() -> io::Result<Option<Stdio>> {
        let named = PathBuf::from(THIS_PROCESS_DESCRIPTORS).join(STANDARD_INPUT.to_string());
        if std::fs::symlink_metadata(&named).is_err() {
            return Ok(None);
        }
        let Ok(found) = std::fs::metadata(&named) else {
            return Ok(None);
        };
        if !found.is_file() {
            return Ok(None);
        }
        match flags_of(STANDARD_INPUT)? & OPEN_FOR {
            OPEN_FOR_READING_ONLY => Ok(None),
            OPEN_FOR_READING_AND_WRITING => {
                let position = position_of(STANDARD_INPUT)?;
                let mut reopened = File::open(&named).map_err(|reason| {
                    io::Error::other(format!(
                        "it is a file opened for reading and writing, and opening that file for reading only failed: {reason}"
                    ))
                })?;
                reopened.seek(SeekFrom::Start(position))?;
                Ok(Some(Stdio::from(reopened)))
            }
            _ => Ok(Some(Stdio::null())),
        }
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
        let read_only = flags_of(descriptor).is_ok_and(|flags| {
            flags & OPEN_FOR == OPEN_FOR_READING_ONLY && flags & ONLY_A_PLACE == 0
        });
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

    fn this_program_is_the_one_running() -> io::Result<bool> {
        let started = std::fs::read(THIS_PROCESS_START_VALUES)?;
        let mappings = std::fs::read_to_string(THIS_PROCESS_MAPPINGS)?;
        let running = std::ptr::from_ref(&IN_THE_PROGRAM_RUNNING).addr();
        Ok(entry_point_in(&started)
            .is_some_and(|entry| one_file_maps_both(&mappings, entry, running)))
    }

    fn entry_point_in(start_values: &[u8]) -> Option<usize> {
        const WORD: usize = std::mem::size_of::<usize>();
        let entry_point = usize::try_from(libc::AT_ENTRY).ok()?;
        start_values
            .chunks_exact(WORD.checked_mul(2)?)
            .find_map(|pair| {
                let (kind, value) = pair.split_at(WORD);
                let kind = usize::from_ne_bytes(kind.try_into().ok()?);
                let value = usize::from_ne_bytes(value.try_into().ok()?);
                (kind == entry_point).then_some(value)
            })
    }

    fn one_file_maps_both(mappings: &str, first: usize, second: usize) -> bool {
        let file_at = |address: usize| {
            mappings
                .lines()
                .filter_map(Mapping::of)
                .find(|mapping| mapping.covers(address))
                .filter(|mapping| mapping.file != 0)
                .map(|mapping| (mapping.device, mapping.file))
        };
        matches!((file_at(first), file_at(second)), (Some(one), Some(other)) if one == other)
    }

    struct Mapping {
        first: usize,
        past: usize,
        device: (libc::c_uint, libc::c_uint),
        file: u64,
    }

    impl Mapping {
        fn of(line: &str) -> Option<Self> {
            let mut fields = line.split_ascii_whitespace();
            let (first, past) = fields.next()?.split_once('-')?;
            let device = fields.nth(2)?.split_once(':')?;
            let file = fields.next()?;
            Some(Self {
                first: usize::from_str_radix(first, 16).ok()?,
                past: usize::from_str_radix(past, 16).ok()?,
                device: (
                    libc::c_uint::from_str_radix(device.0, 16).ok()?,
                    libc::c_uint::from_str_radix(device.1, 16).ok()?,
                ),
                file: file.parse().ok()?,
            })
        }

        fn covers(&self, address: usize) -> bool {
            (self.first..self.past).contains(&address)
        }
    }

    fn flags_of(descriptor: libc::c_uint) -> io::Result<libc::c_int> {
        let described = std::fs::read_to_string(
            PathBuf::from(THIS_PROCESS_DESCRIPTOR_FLAGS).join(descriptor.to_string()),
        )?;
        described
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|flags| libc::c_int::from_str_radix(flags.trim(), 8).ok())
            .ok_or_else(|| io::Error::other(format!("descriptor {descriptor} names no flags")))
    }

    fn position_of(descriptor: libc::c_uint) -> io::Result<u64> {
        let described = std::fs::read_to_string(
            PathBuf::from(THIS_PROCESS_DESCRIPTOR_FLAGS).join(descriptor.to_string()),
        )?;
        described
            .lines()
            .find_map(|line| line.strip_prefix("pos:"))
            .and_then(|position| position.trim().parse().ok())
            .ok_or_else(|| io::Error::other(format!("descriptor {descriptor} names no position")))
    }

    #[cfg(test)]
    mod tests {
        #![allow(clippy::unwrap_used)]

        use super::{entry_point_in, one_file_maps_both};

        const ON_BTRFS: &str = "\
55d0c0a00000-55d0c0b00000 r--p 00000000 00:2f 2717183                    /usr/bin/debar
55d0c0b00000-55d0c0f00000 r-xp 00100000 00:2f 2717183                    /usr/bin/debar
55d0c0f00000-55d0c0f40000 rw-p 00000000 00:00 0                          [heap]
7f1c2a000000-7f1c2a020000 r-xp 00000000 00:2f 2716001                    /usr/lib64/ld-linux-x86-64.so.2
";
        const ON_OVERLAY: &str = "\
aaaab0400000-aaaab0500000 r--p 00000000 08:01 393220                     /usr/local/bin/debar
aaaab0500000-aaaab0900000 r-xp 00100000 08:01 393220                     /usr/local/bin/debar
ffff8a000000-ffff8a020000 r-xp 00000000 08:01 393001                     /lib/ld-linux-aarch64.so.1
";

        fn start_values(pairs: &[(usize, usize)]) -> Vec<u8> {
            pairs
                .iter()
                .flat_map(|(kind, value)| [kind.to_ne_bytes(), value.to_ne_bytes()])
                .flatten()
                .collect()
        }

        #[test]
        fn the_entry_point_is_read_from_the_start_values() {
            let entry = usize::try_from(libc::AT_ENTRY).unwrap();
            let page_size = usize::try_from(libc::AT_PAGESZ).unwrap();
            let read = start_values(&[(page_size, 4096), (entry, 0x55d0_c0b0_1230), (0, 0)]);
            assert_eq!(entry_point_in(&read), Some(0x55d0_c0b0_1230));
            assert_eq!(entry_point_in(&start_values(&[(page_size, 4096)])), None);
        }

        #[test]
        fn the_program_started_maps_this_code_on_btrfs_and_overlay() {
            assert!(one_file_maps_both(
                ON_BTRFS,
                0x55d0_c0b0_1230,
                0x55d0_c0a0_0040
            ));
            assert!(one_file_maps_both(
                ON_OVERLAY,
                0xaaaa_b050_0010,
                0xaaaa_b040_0080
            ));
        }

        #[test]
        fn a_dynamic_loader_started_is_not_the_program_holding_this_code() {
            assert!(!one_file_maps_both(
                ON_BTRFS,
                0x7f1c_2a00_0100,
                0x55d0_c0a0_0040
            ));
            assert!(!one_file_maps_both(
                ON_OVERLAY,
                0xffff_8a00_0100,
                0xaaaa_b040_0080
            ));
        }

        #[test]
        fn memory_mapped_from_no_file_is_no_program() {
            assert!(!one_file_maps_both(
                ON_BTRFS,
                0x55d0_c0f0_0000,
                0x55d0_c0f1_0000
            ));
            assert!(!one_file_maps_both(ON_BTRFS, 0x1000, 0x55d0_c0a0_0040));
        }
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
    if LATEST_CONFINEMENT_WHOLE.load(Ordering::SeqCst) {
        ConfinementInForce::Confined
    } else {
        ConfinementInForce::Unconfined
    }
}

fn recorded(attempt: Result<Confinement, ProcessError>) -> Result<Confinement, ProcessError> {
    let whole = matches!(attempt, Ok(Confinement::Whole { .. }));
    LATEST_CONFINEMENT_WHOLE.store(whole, Ordering::SeqCst);
    attempt
}

#[cfg(target_os = "linux")]
mod on_linux {
    use std::io;
    use std::path::Path;

    use super::super::ProcessError;
    use super::super::landlock_ruleset::LandlockRuleset;
    use super::super::no_new_privileges::forbid_new_privileges;
    use super::super::system_call_filter::SystemCallFilter;
    use super::QuestionsRefused;
    use super::{
        Confinement, MissingFilter, ScannerReach, WhenTheFilterIsRefused,
        a_filter_refusing_to_make_directories_installed, recorded, with_the_descriptors,
    };

    const THIS_PROCESS_THREADS: &str = "/proc/self/task";

    pub fn confine_this_process(
        reading: &[&Path],
        writing: &[&Path],
    ) -> Result<Confinement, ProcessError> {
        recorded(confine(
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
            WhenTheFilterIsRefused::Fail,
        ))
    }

    pub fn confine_this_scanner(reach: &ScannerReach<'_>) -> Result<Confinement, ProcessError> {
        let _ = crate::threads::cores_available();
        recorded(
            confine(
                |ruleset| {
                    ruleset
                        .allow_reading_beneath_the_held(reach.image_place.held_folder())
                        .map_err(failed("allow reading the image's directory"))?;
                    if let Some(private) = reach.private_spill_directory {
                        ruleset
                            .allow_spilling_beneath_the_held(private.held())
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
                if reach.confinement_required {
                    WhenTheFilterIsRefused::Fail
                } else {
                    WhenTheFilterIsRefused::CountItMissing
                },
            )
            .map(|confinement| with_the_descriptors(confinement, reach.inherited)),
        )
    }

    pub fn refuse_the_system_call_filter_to_this_process() -> Result<(), ProcessError> {
        let filter = SystemCallFilter::refusing_the_system_call_filter().ok_or(
            ProcessError::Confinement {
                step: "build the filter refusing the system call filter",
                reason: io::Error::from(io::ErrorKind::Unsupported),
            },
        )?;
        forbid_new_privileges().map_err(failed("forbid new privileges"))?;
        filter
            .install_on_every_thread_of_this_process()
            .map_err(failed("refuse the system call filter"))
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

    pub fn refuse_this_process_questions_to_a_filesystem(
        refused: QuestionsRefused,
    ) -> Result<(), ProcessError> {
        let filter = SystemCallFilter::refusing_questions_to_a_filesystem(refused).ok_or(
            ProcessError::Confinement {
                step: "build the filter refusing questions to a filesystem",
                reason: io::Error::from(io::ErrorKind::Unsupported),
            },
        )?;
        forbid_new_privileges().map_err(failed("forbid new privileges"))?;
        filter
            .install_on_every_thread_of_this_process()
            .map_err(failed("refuse questions to a filesystem"))
    }

    fn failed(step: &'static str) -> impl Fn(io::Error) -> ProcessError {
        move |reason| ProcessError::Confinement { step, reason }
    }

    fn confine(
        rules: impl FnOnce(&mut LandlockRuleset) -> Result<(), ProcessError>,
        filter: Option<SystemCallFilter>,
        when_refused: WhenTheFilterIsRefused,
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
            a_filter_refusing_to_make_directories_installed();
            Some(version)
        } else {
            missing.push(MissingFilter::FilesystemRules);
            None
        };
        match filter {
            Some(filter) => match filter.install_on_every_thread_of_this_process() {
                Ok(()) => a_filter_refusing_to_make_directories_installed(),
                Err(reason)
                    if matches!(reason.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) =>
                {
                    missing.push(MissingFilter::SystemCallFilter);
                }
                Err(reason)
                    if when_refused == WhenTheFilterIsRefused::CountItMissing
                        && matches!(reason.raw_os_error(), Some(libc::EPERM | libc::EACCES)) =>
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
    refuse_the_system_call_filter_to_this_process, refuse_this_process_questions_to_a_filesystem,
};

#[cfg(not(target_os = "linux"))]
pub fn confine_this_process(
    _reading: &[&Path],
    _writing: &[&Path],
) -> Result<Confinement, ProcessError> {
    recorded(Ok(nothing_to_confine_with()))
}

#[cfg(not(target_os = "linux"))]
pub fn confine_this_scanner(reach: &ScannerReach<'_>) -> Result<Confinement, ProcessError> {
    recorded(Ok(with_the_descriptors(
        nothing_to_confine_with(),
        reach.inherited,
    )))
}

#[cfg(not(target_os = "linux"))]
pub fn hide_the_confinement_filters_from_this_process() -> Result<(), ProcessError> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn refuse_the_system_call_filter_to_this_process() -> Result<(), ProcessError> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn refuse_this_process_questions_to_a_filesystem(
    _refused: QuestionsRefused,
) -> Result<(), ProcessError> {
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::descriptor_named_by;

    #[test]
    fn a_descriptor_path_names_its_descriptor_however_its_slashes_are_written() {
        for named in [
            "/dev/fd/7",
            "/dev/fd//7",
            "/dev//fd/7",
            "//dev/fd/7",
            "/dev/fd/./7",
            "/proc/self/fd/7",
            "/proc/self/fd//7",
        ] {
            assert_eq!(descriptor_named_by(Path::new(named)), Some(7), "{named}");
        }
        assert_eq!(descriptor_named_by(Path::new("/dev/fd/0")), Some(0));
        for not_a_descriptor in [
            "/dev/fd",
            "/dev/fd/",
            "/dev/fd/07",
            "/dev/fd/+7",
            "/dev/fd/seven",
            "/dev/fd/../fd/7",
            "/dev/fdx/7",
            "dev/fd/7",
            "/tmp/dev/fd/7",
        ] {
            assert_eq!(
                descriptor_named_by(Path::new(not_a_descriptor)),
                None,
                "{not_a_descriptor}"
            );
        }
    }
}
