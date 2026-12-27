mod child_status;
mod confinement;
mod file_size_limit;
mod freed_memory;
mod inherited_descriptors;
mod memory_limit;
mod process_group;
mod readable_pipe;

#[cfg(target_os = "linux")]
mod landlock_ruleset;
#[cfg(target_os = "linux")]
mod no_new_privileges;
#[cfg(target_os = "linux")]
mod system_call_filter;

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::filesystem::PlainFileName;
use crate::stopwatch::Stopwatch;
use crate::threads::{ThreadsError, start_thread};

pub(crate) use confinement::making_directories_refused;
pub use confinement::{
    Confinement, ConfinementInForce, InheritedDescriptors, MissingFilter, OnlyTheStandardStreams,
    QuestionsRefused, ScannerReach, close_the_inherited_descriptors, confine_this_process,
    confine_this_scanner, confinement_in_force, hide_the_confinement_filters_from_this_process,
    refuse_the_system_call_filter_to_this_process, refuse_this_process_questions_to_a_filesystem,
};

pub use file_size_limit::{FileSizeLimit, limit_each_file_this_process_writes};
pub use freed_memory::FreedMemory;
pub use memory_limit::{MemoryLimit, limit_this_process_memory};
use process_group::{ChildGroup, TIME_TO_END_THE_GROUP};
use readable_pipe::ReadablePipe;

pub const MOST_ERROR_OUTPUT_KEPT: usize = 64 * 1024;

const WAIT_BETWEEN_LOOKS: Duration = Duration::from_millis(5);
const GRACE_FOR_ERROR_OUTPUT: Duration = Duration::from_secs(1);
const LONGEST_WAIT_FOR_ERROR_OUTPUT: Duration = Duration::from_millis(50);
const OWN_PROCESS_GROUP: i32 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    path: PathBuf,
}

impl Program {
    pub fn beside_this_program(name: &PlainFileName) -> Result<Self, ProcessError> {
        let this_program = std::env::current_exe().map_err(ProcessError::ThisProgramUnknown)?;
        let folder = this_program
            .parent()
            .ok_or_else(|| ProcessError::ThisProgramHasNoFolder(this_program.clone()))?;
        Self::at(&folder.join(name.as_str()))
    }

    pub fn at(path: &Path) -> Result<Self, ProcessError> {
        if !path.is_absolute() {
            return Err(ProcessError::ProgramPathNotAbsolute(path.to_path_buf()));
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HowItEnded {
    Exited(i32),
    EndedBySignal(i32),
    OutOfTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildEnd {
    pub how: HowItEnded,
    pub error_output: Vec<u8>,
}

#[derive(Debug)]
pub enum ProcessError {
    ThisProgramUnknown(io::Error),
    ThisProgramHasNoFolder(PathBuf),
    ProgramPathNotAbsolute(PathBuf),
    Start {
        program: PathBuf,
        reason: io::Error,
    },
    Wait {
        program: PathBuf,
        reason: io::Error,
    },
    End {
        program: PathBuf,
        reason: io::Error,
    },
    ErrorOutputUnreadable {
        program: PathBuf,
        reason: io::Error,
    },
    ErrorOutputReaderLost {
        program: PathBuf,
    },
    ErrorOutputReaderNotStarted {
        program: PathBuf,
        reason: ThreadsError,
    },
    ChildStatusDiscarded {
        program: PathBuf,
    },
    MemoryLimit(io::Error),
    FileSizeLimit(io::Error),
    Confinement {
        step: &'static str,
        reason: io::Error,
    },
    ConfinementNeedsOneThread {
        threads: usize,
    },
    NamedDescriptorRefused {
        path: PathBuf,
    },
}

impl fmt::Display for ProcessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ThisProgramUnknown(reason) => {
                write!(formatter, "cannot find this program's own path: {reason}")
            }
            Self::ThisProgramHasNoFolder(path) => {
                write!(formatter, "{} is in no folder", path.display())
            }
            Self::ProgramPathNotAbsolute(path) => write!(
                formatter,
                "{} is not an absolute path; a child program is started only from a fixed path",
                path.display()
            ),
            Self::Start { program, reason } => {
                write!(formatter, "cannot start {}: {reason}", program.display())
            }
            Self::Wait { program, reason } => {
                write!(formatter, "cannot wait for {}: {reason}", program.display())
            }
            Self::End { program, reason } => {
                write!(formatter, "cannot end {}: {reason}", program.display())
            }
            Self::ErrorOutputUnreadable { program, reason } => write!(
                formatter,
                "cannot read the error output of {}: {reason}",
                program.display()
            ),
            Self::ErrorOutputReaderLost { program } => write!(
                formatter,
                "the thread reading the error output of {} ended without its result",
                program.display()
            ),
            Self::ErrorOutputReaderNotStarted { program, reason } => write!(
                formatter,
                "cannot read the error output of {}: {reason}",
                program.display()
            ),
            Self::ChildStatusDiscarded { program } => write!(
                formatter,
                "cannot start {}: this process ignores SIGCHLD or does not wait for its children, so a child's status could be taken before its group is ended",
                program.display()
            ),
            Self::FileSizeLimit(reason) => {
                write!(
                    formatter,
                    "cannot limit the files this process writes: {reason}"
                )
            }
            Self::MemoryLimit(reason) => {
                write!(formatter, "cannot limit this process's memory: {reason}")
            }
            Self::Confinement { step, reason } => {
                write!(formatter, "cannot confine this process ({step}): {reason}")
            }
            Self::NamedDescriptorRefused { path } => write!(
                formatter,
                "{} names an inherited descriptor that is not a regular file opened only for reading",
                path.display()
            ),
            Self::ConfinementNeedsOneThread { threads } => write!(
                formatter,
                "cannot confine this process: it runs {threads} threads, and its confinement holds only for a process confined while it has one"
            ),
        }
    }
}

impl std::error::Error for ProcessError {}

type ReaderWork = Box<dyn FnOnce() -> io::Result<Vec<u8>> + Send>;
type ReaderHandle = JoinHandle<io::Result<Vec<u8>>>;

pub fn run_to_end(
    program: &Program,
    arguments: &[OsString],
    time_allowed: Duration,
) -> Result<ChildEnd, ProcessError> {
    run_to_end_starting_the_reader_by(program, arguments, time_allowed, start_thread)
}

fn run_to_end_starting_the_reader_by(
    program: &Program,
    arguments: &[OsString],
    time_allowed: Duration,
    start_reader: impl FnOnce(ReaderWork) -> Result<ReaderHandle, ThreadsError>,
) -> Result<ChildEnd, ProcessError> {
    let started_at = Stopwatch::start();
    let start_failed = |reason| ProcessError::Start {
        program: program.path.clone(),
        reason,
    };
    let end_failed = |reason| ProcessError::End {
        program: program.path.clone(),
        reason,
    };
    if !child_status::this_process_keeps_its_children_s_status().map_err(start_failed)? {
        return Err(ProcessError::ChildStatusDiscarded {
            program: program.path.clone(),
        });
    }
    process_group::adopt_orphaned_descendants().map_err(start_failed)?;
    let mut command = Command::new(&program.path);
    command
        .args(arguments)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(OWN_PROCESS_GROUP);
    inherited_descriptors::keep_only_the_standard_streams(&mut command);
    process_group::bind_every_descendant_to_this_process_and_the_group(&mut command)
        .map_err(start_failed)?;
    let mut group = ChildGroup::led_by(command.spawn().map_err(start_failed)?);
    let error_output = match group.leader().stderr.take() {
        Some(stream) => match ErrorOutput::read_aside(stream, start_reader) {
            Ok(reader) => Some(reader),
            Err(reason) => {
                group
                    .end_and_reap_every_member(TIME_TO_END_THE_GROUP)
                    .map_err(end_failed)?;
                return Err(ProcessError::ErrorOutputReaderNotStarted {
                    program: program.path.clone(),
                    reason,
                });
            }
        },
        None => None,
    };
    let waited = wait_within(&group, &program.path, &started_at, time_allowed);
    let ended = group
        .end_and_reap_every_member(TIME_TO_END_THE_GROUP)
        .map_err(end_failed);
    ended?;
    let how = waited?;
    let error_output = match error_output {
        Some(reader) => reader.finish_by(
            &started_at,
            time_allowed.saturating_add(GRACE_FOR_ERROR_OUTPUT),
            &program.path,
        )?,
        None => Vec::new(),
    };
    Ok(ChildEnd { how, error_output })
}

struct ErrorOutput {
    stop: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    reader: Option<JoinHandle<io::Result<Vec<u8>>>>,
}

impl ErrorOutput {
    fn read_aside(
        stream: std::process::ChildStderr,
        start_reader: impl FnOnce(ReaderWork) -> Result<ReaderHandle, ThreadsError>,
    ) -> Result<Self, ThreadsError> {
        let stop = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let (stop_seen, finished_told) = (Arc::clone(&stop), Arc::clone(&finished));
        let reader = start_reader(Box::new(move || {
            let read = read_until_closed_or_stopped(ReadablePipe::new(stream), &stop_seen);
            finished_told.store(true, Ordering::Release);
            read
        }))?;
        Ok(Self {
            stop,
            finished,
            reader: Some(reader),
        })
    }

    fn finish_by(
        mut self,
        started_at: &Stopwatch,
        deadline: Duration,
        program: &Path,
    ) -> Result<Vec<u8>, ProcessError> {
        while !self.finished.load(Ordering::Acquire) && started_at.elapsed() < deadline {
            std::thread::sleep(WAIT_BETWEEN_LOOKS);
        }
        self.stop_and_join()
            .ok_or_else(|| ProcessError::ErrorOutputReaderLost {
                program: program.to_path_buf(),
            })?
            .map_err(|reason| ProcessError::ErrorOutputUnreadable {
                program: program.to_path_buf(),
                reason,
            })
    }

    fn stop_and_join(&mut self) -> Option<io::Result<Vec<u8>>> {
        self.stop.store(true, Ordering::Release);
        self.reader.take()?.join().ok()
    }
}

impl Drop for ErrorOutput {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

fn read_until_closed_or_stopped(mut pipe: ReadablePipe, stop: &AtomicBool) -> io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    let mut buffer = [0u8; 4096];
    while !stop.load(Ordering::Acquire) {
        if !pipe.wait_until_readable(LONGEST_WAIT_FOR_ERROR_OUTPUT)? {
            continue;
        }
        let read = pipe.stream().read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let room = MOST_ERROR_OUTPUT_KEPT.saturating_sub(kept.len());
        kept.extend(buffer.iter().take(read.min(room)));
    }
    Ok(kept)
}

fn wait_within(
    group: &ChildGroup,
    program: &Path,
    started_at: &Stopwatch,
    time_allowed: Duration,
) -> Result<HowItEnded, ProcessError> {
    loop {
        let ended = group
            .how_the_leader_ended()
            .map_err(|reason| ProcessError::Wait {
                program: program.to_path_buf(),
                reason,
            })?;
        if let Some(how) = ended {
            return Ok(how);
        }
        if started_at.elapsed() >= time_allowed {
            return Ok(HowItEnded::OutOfTime);
        }
        std::thread::sleep(WAIT_BETWEEN_LOOKS);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::ffi::OsString;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::{ProcessError, Program, run_to_end_starting_the_reader_by};
    use crate::threads::ThreadsError;

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot start a process")]
    fn a_reader_that_cannot_start_ends_and_reaps_the_child_s_group_and_fails() {
        let folder =
            std::env::temp_dir().join(format!("debar reader start {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let started_file = folder.join("started");
        let arguments: Vec<OsString> = vec![
            "-c".into(),
            "sleep 600 & echo $$ $! > \"$1.partial\" && mv \"$1.partial\" \"$1\"; wait".into(),
            "sh".into(),
            started_file.clone().into_os_string(),
        ];

        let ended = run_to_end_starting_the_reader_by(
            &Program::at(Path::new("/bin/sh")).unwrap(),
            &arguments,
            Duration::from_secs(60),
            |_| {
                let waiting_since = Instant::now();
                while !started_file.exists() {
                    assert!(waiting_since.elapsed() < Duration::from_secs(30));
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(ThreadsError::CannotStart(std::io::Error::from(
                    std::io::ErrorKind::WouldBlock,
                )))
            },
        );

        assert!(matches!(
            ended,
            Err(ProcessError::ErrorOutputReaderNotStarted { .. })
        ));
        let started = std::fs::read_to_string(&started_file).unwrap();
        for member in started.split_whitespace() {
            assert!(
                !Path::new("/proc").join(member).exists(),
                "member {member} of the child's group still exists"
            );
        }
    }
}
