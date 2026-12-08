use super::ProcessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSizeLimit {
    Set,
    NotEnforcedHere,
}

#[cfg(target_os = "linux")]
pub fn limit_each_file_this_process_writes(most_bytes: u64) -> Result<FileSizeLimit, ProcessError> {
    let limit = libc::rlimit {
        rlim_cur: most_bytes,
        rlim_max: most_bytes,
    };
    // SAFETY: setrlimit reads one rlimit from the struct it is handed, which lives for
    // the whole call, and changes only this process's own limit.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &raw const limit) };
    if set != 0 {
        return Err(ProcessError::FileSizeLimit(std::io::Error::last_os_error()));
    }
    // SAFETY: ignoring SIGXFSZ installs no handler and touches no memory; a write past the
    // limit then fails with EFBIG instead of ending this process.
    let ignored = unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    if ignored == libc::SIG_ERR {
        return Err(ProcessError::FileSizeLimit(std::io::Error::last_os_error()));
    }
    Ok(FileSizeLimit::Set)
}

#[cfg(not(target_os = "linux"))]
pub fn limit_each_file_this_process_writes(
    _most_bytes: u64,
) -> Result<FileSizeLimit, ProcessError> {
    Ok(FileSizeLimit::NotEnforcedHere)
}
