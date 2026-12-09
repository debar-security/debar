use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd};
use std::ptr::NonNull;

const MOST_DESCRIPTORS_PASSED: usize = 8;
const DESCRIPTOR_BYTES: usize = size_of::<libc::c_int>();
const MOST_DESCRIPTOR_BYTES_PASSED: usize = MOST_DESCRIPTORS_PASSED * DESCRIPTOR_BYTES;
const CONTROL_ALIGNMENT_BYTES: usize = size_of::<u64>();

pub(crate) enum OneByte {
    Ended,
    Arrived {
        descriptors: Vec<OwnedFd>,
        more_than_fit: bool,
    },
}

pub(crate) fn receive_one_byte(socket: BorrowedFd<'_>) -> io::Result<OneByte> {
    let space = control_space(MOST_DESCRIPTOR_BYTES_PASSED)?;
    let mut control = vec![0_u64; space.div_ceil(CONTROL_ALIGNMENT_BYTES)];
    let mut byte = [0_u8; 1];
    let mut part = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    let mut message = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &raw mut part,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr().cast(),
        msg_controllen: space,
        msg_flags: 0,
    };
    // SAFETY: recvmsg writes at most one byte into `byte`, at most `space` bytes into
    // `control` and the message's lengths and flags into `message`, all alive for the call;
    // the descriptor is borrowed open for it.
    let received =
        unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptors = raw_descriptors_in(&message)
        .into_iter()
        .map(take_received)
        .collect();
    if received == 0 {
        return Ok(OneByte::Ended);
    }
    Ok(OneByte::Arrived {
        descriptors,
        more_than_fit: message.msg_flags & libc::MSG_CTRUNC != 0,
    })
}

pub(crate) fn send_with_one_byte(
    socket: BorrowedFd<'_>,
    descriptors: &[BorrowedFd<'_>],
) -> io::Result<()> {
    if descriptors.len() > MOST_DESCRIPTORS_PASSED {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let raw: Vec<libc::c_int> = descriptors.iter().map(AsRawFd::as_raw_fd).collect();
    let space = control_space(std::mem::size_of_val(raw.as_slice()))?;
    let mut control = vec![0_u64; space.div_ceil(CONTROL_ALIGNMENT_BYTES)];
    let mut byte = *b"F";
    let mut part = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    let carries_descriptors = !raw.is_empty();
    let message = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &raw mut part,
        msg_iovlen: 1,
        msg_control: if carries_descriptors {
            control.as_mut_ptr().cast()
        } else {
            std::ptr::null_mut()
        },
        msg_controllen: if carries_descriptors { space } else { 0 },
        msg_flags: 0,
    };
    if carries_descriptors {
        write_rights_header(&message, &raw)?;
    }
    // SAFETY: sendmsg reads the message, its one-byte part and its control buffer, all
    // alive for the call, and the descriptor is borrowed open for it.
    let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, 0) };
    if sent == 1 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn write_rights_header(message: &libc::msghdr, descriptors: &[libc::c_int]) -> io::Result<()> {
    let invalid = |_| io::Error::from(io::ErrorKind::InvalidInput);
    let data_bytes = std::mem::size_of_val(descriptors);
    let data_length = u32::try_from(data_bytes).map_err(invalid)?;
    // SAFETY: CMSG_FIRSTHDR reads the message's control pointer and length, and returns a
    // pointer inside that buffer, sized by CMSG_SPACE for one header, or null.
    let header = unsafe { libc::CMSG_FIRSTHDR(message) };
    let header = NonNull::new(header)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .as_ptr();
    // SAFETY: CMSG_LEN computes a size from its argument and touches no memory.
    let length = unsafe { libc::CMSG_LEN(data_length) };
    let filled = libc::cmsghdr {
        cmsg_len: usize::try_from(length).map_err(invalid)?,
        cmsg_level: libc::SOL_SOCKET,
        cmsg_type: libc::SCM_RIGHTS,
    };
    // SAFETY: header points at the first header's place inside the control buffer, which
    // is aligned for a cmsghdr and outlives this call.
    unsafe { header.write(filled) };
    // SAFETY: CMSG_DATA only offsets the header's pointer past the header.
    let data = unsafe { libc::CMSG_DATA(header) };
    // SAFETY: the data part has room for data_bytes, as CMSG_SPACE sized the control
    // buffer, and does not overlap `descriptors`.
    unsafe { std::ptr::copy_nonoverlapping(descriptors.as_ptr().cast::<u8>(), data, data_bytes) };
    Ok(())
}

fn control_space(data_bytes: usize) -> io::Result<usize> {
    let descriptor_bytes =
        u32::try_from(data_bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: CMSG_SPACE computes a size from its argument and touches no memory.
    let space = unsafe { libc::CMSG_SPACE(descriptor_bytes) };
    usize::try_from(space).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn take_received(descriptor: libc::c_int) -> OwnedFd {
    // SAFETY: the kernel installed this descriptor in this process for the message just
    // received, and each is taken once, here, so no other owner holds it.
    unsafe { OwnedFd::from_raw_fd(descriptor) }
}

fn raw_descriptors_in(message: &libc::msghdr) -> Vec<libc::c_int> {
    let mut descriptors = Vec::new();
    // SAFETY: CMSG_LEN computes a size from its argument and touches no memory.
    let data_offset = unsafe { libc::CMSG_LEN(0) };
    let Ok(data_offset) = usize::try_from(data_offset) else {
        return descriptors;
    };
    // SAFETY: CMSG_FIRSTHDR reads the message's control pointer and length, and returns a
    // pointer inside that buffer or null.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(message) };
    while let Some(present) = NonNull::new(header) {
        // SAFETY: a header CMSG_FIRSTHDR or CMSG_NXTHDR returns lies whole inside the
        // control buffer, aligned for a cmsghdr, which the message borrows for this call.
        let filled = unsafe { present.read() };
        if filled.cmsg_level == libc::SOL_SOCKET && filled.cmsg_type == libc::SCM_RIGHTS {
            let carried = filled
                .cmsg_len
                .saturating_sub(data_offset)
                .checked_div(DESCRIPTOR_BYTES)
                .unwrap_or(0);
            // SAFETY: CMSG_DATA only offsets the header's pointer past the header.
            let data = unsafe { libc::CMSG_DATA(present.as_ptr()) };
            for index in 0..carried.min(MOST_DESCRIPTORS_PASSED) {
                let place = data
                    .wrapping_add(index.saturating_mul(DESCRIPTOR_BYTES))
                    .cast::<[u8; DESCRIPTOR_BYTES]>();
                // SAFETY: the header's length says its data holds `carried` descriptors, all
                // inside the control buffer, which CMSG_SPACE sized for this many; each is
                // read as bytes, unaligned, since the data need not be aligned for a c_int.
                let bytes = unsafe { place.read_unaligned() };
                descriptors.push(libc::c_int::from_ne_bytes(bytes));
            }
        }
        // SAFETY: CMSG_NXTHDR reads the present header's length and the message's control
        // bounds, and returns the next header inside the buffer or null.
        header = unsafe { libc::CMSG_NXTHDR(message, present.as_ptr()) };
    }
    descriptors
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::{CONTROL_ALIGNMENT_BYTES, raw_descriptors_in};
    use std::mem::size_of;

    fn control_holding(headers: &[(libc::c_int, libc::c_int, &[libc::c_int])]) -> Vec<u64> {
        let mut bytes = Vec::new();
        for (level, kind, descriptors) in headers {
            let data_bytes = std::mem::size_of_val(*descriptors);
            let length = size_of::<libc::cmsghdr>() + data_bytes;
            bytes.extend_from_slice(&length.to_ne_bytes());
            bytes.extend_from_slice(&level.to_ne_bytes());
            bytes.extend_from_slice(&kind.to_ne_bytes());
            for descriptor in *descriptors {
                bytes.extend_from_slice(&descriptor.to_ne_bytes());
            }
            while bytes.len() % CONTROL_ALIGNMENT_BYTES != 0 {
                bytes.push(0);
            }
        }
        bytes
            .chunks(CONTROL_ALIGNMENT_BYTES)
            .map(|word| {
                let mut whole = [0_u8; CONTROL_ALIGNMENT_BYTES];
                whole
                    .iter_mut()
                    .zip(word)
                    .for_each(|(to, from)| *to = *from);
                u64::from_ne_bytes(whole)
            })
            .collect()
    }

    fn descriptors_read_from(control: &mut [u64]) -> Vec<libc::c_int> {
        let message = libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: std::ptr::null_mut(),
            msg_iovlen: 0,
            msg_control: control.as_mut_ptr().cast(),
            msg_controllen: std::mem::size_of_val(control),
            msg_flags: 0,
        };
        raw_descriptors_in(&message)
    }

    #[test]
    fn every_descriptor_a_rights_message_carries_is_read() {
        let mut control = control_holding(&[(libc::SOL_SOCKET, libc::SCM_RIGHTS, &[7, 9, 11])]);
        assert_eq!(descriptors_read_from(&mut control), vec![7, 9, 11]);
    }

    #[test]
    fn descriptors_are_read_from_every_rights_message_and_from_no_other() {
        let mut control = control_holding(&[
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS, &[1, 2, 3]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[5]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[6]),
        ]);
        assert_eq!(descriptors_read_from(&mut control), vec![5, 6]);
    }

    #[test]
    fn an_empty_control_buffer_carries_no_descriptor() {
        assert_eq!(descriptors_read_from(&mut []), Vec::<libc::c_int>::new());
    }
}
