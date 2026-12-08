use std::io;

pub(super) fn forbid_new_privileges() -> io::Result<()> {
    let on: libc::c_ulong = 1;
    let unused: libc::c_ulong = 0;
    // SAFETY: PR_SET_NO_NEW_PRIVS reads no memory; it only sets a flag of the calling
    // thread, inherited by every thread and process it starts afterwards, that none of
    // them can clear.
    let set = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, on, unused, unused, unused) };
    if set == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
