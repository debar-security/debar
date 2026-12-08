mod confinement;
mod inherited_descriptors;
mod memory_limit;

#[cfg(target_os = "linux")]
mod landlock_ruleset;
#[cfg(target_os = "linux")]
mod no_new_privileges;
#[cfg(target_os = "linux")]
mod system_call_filter;

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::filesystem::PlainFileName;

pub use confinement::{Confinement, MissingFilter, confine_this_process};
pub use memory_limit::{MemoryLimit, limit_this_process_memory};

pub const MOST_ERROR_OUTPUT_KEPT: usize = 64 * 1024;

const WAIT_BETWEEN_LOOKS: Duration = Duration::from_millis(5);
const GRACE_FOR_ERROR_OUTPUT: Duration = Duration::from_secs(1);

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
    ExitUnexplained {
        program: PathBuf,
    },
    MemoryLimit(io::Error),
    Confinement {
        step: &'static str,
        reason: io::Error,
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
            Self::ExitUnexplained { program } => write!(
                formatter,
                "{} ended with neither an exit code nor a signal",
                program.display()
            ),
            Self::MemoryLimit(reason) => {
                write!(formatter, "cannot limit this process's memory: {reason}")
            }
            Self::Confinement { step, reason } => {
                write!(formatter, "cannot confine this process ({step}): {reason}")
            }
        }
    }
}

impl std::error::Error for ProcessError {}

pub fn run_to_end(
    program: &Program,
    arguments: &[OsString],
    time_allowed: Duration,
) -> Result<ChildEnd, ProcessError> {
    let started_at = Instant::now();
    let mut command = Command::new(&program.path);
    command
        .args(arguments)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    inherited_descriptors::keep_only_the_standard_streams(&mut command);
    let mut child = command.spawn().map_err(|reason| ProcessError::Start {
        program: program.path.clone(),
        reason,
    })?;
    let error_output = child.stderr.take().map(ErrorOutput::read_aside);
    let how = wait_within(&mut child, &program.path, started_at, time_allowed)?;
    let error_output = error_output.map_or_else(Vec::new, |output| {
        output.kept_by(
            started_at,
            time_allowed.saturating_add(GRACE_FOR_ERROR_OUTPUT),
        )
    });
    Ok(ChildEnd { how, error_output })
}

struct ErrorOutput {
    kept: Arc<Mutex<Vec<u8>>>,
    finished: mpsc::Receiver<()>,
}

impl ErrorOutput {
    fn read_aside(mut stream: std::process::ChildStderr) -> Self {
        let kept = Arc::new(Mutex::new(Vec::new()));
        let (finish, finished) = mpsc::channel();
        let kept_by_reader = Arc::clone(&kept);
        std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            while let Ok(read) = stream.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                if let Ok(mut kept) = kept_by_reader.lock() {
                    let room = MOST_ERROR_OUTPUT_KEPT.saturating_sub(kept.len());
                    kept.extend(buffer.iter().take(read.min(room)));
                }
            }
            let _ = finish.send(());
        });
        Self { kept, finished }
    }

    fn kept_by(self, started_at: Instant, time_allowed: Duration) -> Vec<u8> {
        let time_left = time_allowed.saturating_sub(started_at.elapsed());
        let _ = self.finished.recv_timeout(time_left);
        self.kept
            .lock()
            .map(|kept| kept.clone())
            .unwrap_or_default()
    }
}

fn wait_within(
    child: &mut Child,
    program: &Path,
    started_at: Instant,
    time_allowed: Duration,
) -> Result<HowItEnded, ProcessError> {
    loop {
        let waited = child.try_wait().map_err(|reason| ProcessError::Wait {
            program: program.to_path_buf(),
            reason,
        })?;
        if let Some(status) = waited {
            return how_it_ended(status, program);
        }
        if started_at.elapsed() >= time_allowed {
            child.kill().map_err(|reason| ProcessError::End {
                program: program.to_path_buf(),
                reason,
            })?;
            child.wait().map_err(|reason| ProcessError::Wait {
                program: program.to_path_buf(),
                reason,
            })?;
            return Ok(HowItEnded::OutOfTime);
        }
        std::thread::sleep(WAIT_BETWEEN_LOOKS);
    }
}

fn how_it_ended(status: ExitStatus, program: &Path) -> Result<HowItEnded, ProcessError> {
    use std::os::unix::process::ExitStatusExt as _;
    if let Some(code) = status.code() {
        return Ok(HowItEnded::Exited(code));
    }
    status
        .signal()
        .map(HowItEnded::EndedBySignal)
        .ok_or_else(|| ProcessError::ExitUnexplained {
            program: program.to_path_buf(),
        })
}
