use std::io;
use std::os::fd::AsRawFd as _;
use std::process::ChildStderr;
use std::time::Duration;

pub(super) struct ReadablePipe {
    stream: ChildStderr,
}

impl ReadablePipe {
    pub(super) fn new(stream: ChildStderr) -> Self {
        Self { stream }
    }

    pub(super) fn stream(&mut self) -> &mut ChildStderr {
        &mut self.stream
    }

    pub(super) fn wait_until_readable(&self, at_most: Duration) -> io::Result<bool> {
        let mut watched = libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let milliseconds = libc::c_int::try_from(at_most.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: poll reads and writes the one pollfd it is handed, which lives for the
        // whole call, and the descriptor in it is this pipe's, open while self lives.
        let ready = unsafe { libc::poll(&raw mut watched, 1, milliseconds) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(error)
            };
        }
        Ok(ready > 0)
    }
}
