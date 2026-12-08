use super::ProcessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryLimit {
    Set,
    NotEnforcedHere,
}

#[cfg(target_os = "linux")]
pub fn limit_this_process_memory(most_bytes: u64) -> Result<MemoryLimit, ProcessError> {
    let limit = libc::rlimit {
        rlim_cur: most_bytes,
        rlim_max: most_bytes,
    };
    // SAFETY: setrlimit reads one rlimit from the struct it is handed, which lives for
    // the whole call, and changes only this process's own limit.
    let set = unsafe { libc::setrlimit(libc::RLIMIT_AS, &raw const limit) };
    if set == 0 {
        Ok(MemoryLimit::Set)
    } else {
        Err(ProcessError::MemoryLimit(std::io::Error::last_os_error()))
    }
}

#[cfg(not(target_os = "linux"))]
pub fn limit_this_process_memory(_most_bytes: u64) -> Result<MemoryLimit, ProcessError> {
    Ok(MemoryLimit::NotEnforcedHere)
}
