use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use super::{FilesystemError, Operation, failed};

pub fn free_bytes_for_this_user(folder: &Path) -> Result<u64, FilesystemError> {
    let name = CString::new(folder.as_os_str().as_bytes())
        .map_err(|_| failed(Operation::Inspect, folder)(io::ErrorKind::InvalidInput.into()))?;
    // SAFETY: an all-zero statvfs is a valid value of that plain C struct.
    let mut status: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: statvfs reads the NUL-terminated name, which lives for the whole call, and
    // writes one statvfs into `status`, which it may wholly overwrite.
    let read = unsafe { libc::statvfs(name.as_ptr(), &raw mut status) };
    if read != 0 {
        return Err(failed(Operation::Inspect, folder)(
            io::Error::last_os_error(),
        ));
    }
    let blocks_free = as_a_count(status.f_bavail);
    let block_bytes = as_a_count(status.f_frsize);
    Ok(blocks_free.saturating_mul(block_bytes))
}

fn as_a_count(field: impl Into<u64>) -> u64 {
    field.into()
}
