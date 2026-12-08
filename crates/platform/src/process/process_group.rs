use std::io;
use std::process::Child;

pub(super) struct ProcessGroup {
    leader: libc::pid_t,
}

impl ProcessGroup {
    pub(super) fn led_by(child: &Child) -> io::Result<Self> {
        let leader = libc::pid_t::try_from(child.id())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        Ok(Self { leader })
    }

    pub(super) fn end_every_member(&self) -> io::Result<()> {
        let group = self
            .leader
            .checked_neg()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        // SAFETY: kill reads no memory; a negative process number sends the signal to every
        // process of that group, which the child leads from its start and which outlives
        // the leader while any member still runs.
        let sent = unsafe { libc::kill(group, libc::SIGKILL) };
        if sent == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error)
        }
    }
}
