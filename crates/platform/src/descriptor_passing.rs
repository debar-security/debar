use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd};
use std::ptr::NonNull;

const MOST_DESCRIPTORS_PASSED: usize = 8;
const DESCRIPTOR_BYTES: usize = size_of::<libc::c_int>();
const CONTROL_ALIGNMENT_BYTES: usize = size_of::<u64>();
const PROCESS_DESCRIPTOR_MESSAGE: libc::c_int = 0x04;

pub(crate) enum OneByte {
    Ended,
    Arrived {
        descriptors: Vec<OwnedFd>,
        more_than_fit: bool,
    },
}

pub(crate) fn receive_one_byte(socket: BorrowedFd<'_>) -> io::Result<OneByte> {
    ControlMessages::with_room_to_receive()?.receive_one_byte(socket)
}

pub(crate) fn send_with_one_byte(
    socket: BorrowedFd<'_>,
    descriptors: &[BorrowedFd<'_>],
) -> io::Result<()> {
    if descriptors.len() > MOST_DESCRIPTORS_PASSED {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let raw: Vec<libc::c_int> = descriptors.iter().map(AsRawFd::as_raw_fd).collect();
    ControlMessages::carrying_rights(&raw)?.send_one_byte(socket)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carried {
    Right(libc::c_int),
    ProcessDescriptor(libc::c_int),
}

struct ControlMessages {
    words: Vec<u64>,
    capacity: usize,
}

impl ControlMessages {
    fn with_room_to_receive() -> io::Result<Self> {
        let room = [
            MOST_DESCRIPTORS_PASSED.saturating_mul(DESCRIPTOR_BYTES),
            size_of::<libc::ucred>(),
            DESCRIPTOR_BYTES,
        ]
        .into_iter()
        .try_fold(0_usize, |total, data_bytes| {
            total
                .checked_add(message_space(data_bytes)?)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
        })?;
        Ok(Self::of_capacity(room))
    }

    fn of_capacity(capacity: usize) -> Self {
        Self {
            words: vec![0; capacity.div_ceil(CONTROL_ALIGNMENT_BYTES)],
            capacity,
        }
    }

    fn carrying_rights(descriptors: &[libc::c_int]) -> io::Result<Self> {
        if descriptors.is_empty() {
            return Ok(Self::of_capacity(0));
        }
        let invalid = |_| io::Error::from(io::ErrorKind::InvalidInput);
        let data_bytes = std::mem::size_of_val(descriptors);
        let mut control = Self::of_capacity(message_space(data_bytes)?);
        let data_length = u32::try_from(data_bytes).map_err(invalid)?;
        // SAFETY: CMSG_LEN computes a size from its argument and touches no memory.
        let length = unsafe { libc::CMSG_LEN(data_length) };
        let filled = libc::cmsghdr {
            cmsg_len: usize::try_from(length).map_err(invalid)?,
            cmsg_level: libc::SOL_SOCKET,
            cmsg_type: libc::SCM_RIGHTS,
        };
        let message = control.message_over(std::ptr::null_mut());
        // SAFETY: CMSG_FIRSTHDR reads the message's control pointer and length, which cover
        // this buffer's `capacity` bytes, and returns a pointer inside it or null.
        let header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
        let header = NonNull::new(header)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
            .as_ptr();
        // SAFETY: header points at the first header's place inside this buffer, which is
        // aligned for a cmsghdr and was sized by CMSG_SPACE for this header and its data.
        unsafe { header.write(filled) };
        // SAFETY: CMSG_DATA only offsets the header's pointer past the header.
        let data = unsafe { libc::CMSG_DATA(header) };
        // SAFETY: the data part has room for data_bytes inside this buffer, as CMSG_SPACE
        // sized it, and does not overlap `descriptors`.
        unsafe {
            std::ptr::copy_nonoverlapping(descriptors.as_ptr().cast::<u8>(), data, data_bytes);
        }
        Ok(control)
    }

    fn message_over(&mut self, part: *mut libc::iovec) -> libc::msghdr {
        let control = if self.capacity == 0 {
            std::ptr::null_mut()
        } else {
            self.words.as_mut_ptr().cast()
        };
        libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: part,
            msg_iovlen: usize::from(!part.is_null()),
            msg_control: control,
            msg_controllen: self.capacity,
            msg_flags: 0,
        }
    }

    fn send_one_byte(mut self, socket: BorrowedFd<'_>) -> io::Result<()> {
        let mut byte = *b"F";
        let mut part = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        let message = self.message_over(&raw mut part);
        // SAFETY: sendmsg reads the message, its one-byte part and this buffer's `capacity`
        // bytes, all alive for the call; the descriptor is borrowed open for it.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, 0) };
        if sent == 1 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn receive_one_byte(mut self, socket: BorrowedFd<'_>) -> io::Result<OneByte> {
        let mut byte = [0_u8; 1];
        let mut part = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        let mut message = self.message_over(&raw mut part);
        // SAFETY: recvmsg writes at most one byte into `byte`, at most `capacity` bytes into
        // this buffer and the message's lengths and flags into `message`, all alive for the
        // call; the descriptor is borrowed open for it.
        let received =
            unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC) };
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        let more_than_fit = message.msg_flags & libc::MSG_CTRUNC != 0;
        let mut descriptors = Vec::new();
        for carried in self.carried(message.msg_controllen) {
            match carried {
                Carried::Right(descriptor) => descriptors.push(take_installed(descriptor)),
                Carried::ProcessDescriptor(descriptor) => drop(take_installed(descriptor)),
            }
        }
        if received == 0 {
            return Ok(OneByte::Ended);
        }
        Ok(OneByte::Arrived {
            descriptors,
            more_than_fit,
        })
    }

    fn carried(&mut self, filled: usize) -> Vec<Carried> {
        let mut carried = Vec::new();
        // SAFETY: CMSG_LEN computes a size from its argument and touches no memory.
        let data_offset = unsafe { libc::CMSG_LEN(0) };
        let Ok(data_offset) = usize::try_from(data_offset) else {
            return carried;
        };
        let mut message = self.message_over(std::ptr::null_mut());
        message.msg_controllen = filled.min(self.capacity);
        let buffer_end = self
            .words
            .as_ptr()
            .addr()
            .saturating_add(message.msg_controllen);
        // SAFETY: CMSG_FIRSTHDR reads the message's control pointer and length, which lie
        // inside this buffer, and returns a pointer inside it or null.
        let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
        while let Some(present) = NonNull::new(header) {
            // SAFETY: a header CMSG_FIRSTHDR or CMSG_NXTHDR returns lies whole inside this
            // buffer, aligned for a cmsghdr, and the buffer is borrowed for this call.
            let found = unsafe { present.read() };
            let left_in_buffer = buffer_end.saturating_sub(present.as_ptr().addr());
            if found.cmsg_len < data_offset || found.cmsg_len > left_in_buffer {
                break;
            }
            let make: Option<fn(libc::c_int) -> Carried> = match (found.cmsg_level, found.cmsg_type)
            {
                (libc::SOL_SOCKET, libc::SCM_RIGHTS) => Some(Carried::Right),
                (libc::SOL_SOCKET, PROCESS_DESCRIPTOR_MESSAGE) => Some(Carried::ProcessDescriptor),
                _ => None,
            };
            if let Some(make) = make {
                let count = found
                    .cmsg_len
                    .saturating_sub(data_offset)
                    .checked_div(DESCRIPTOR_BYTES)
                    .unwrap_or(0);
                // SAFETY: CMSG_DATA only offsets the header's pointer past the header.
                let data = unsafe { libc::CMSG_DATA(present.as_ptr()) };
                for index in 0..count {
                    let place = data
                        .wrapping_add(index.saturating_mul(DESCRIPTOR_BYTES))
                        .cast::<[u8; DESCRIPTOR_BYTES]>();
                    // SAFETY: the header's length, checked above to end inside the filled part
                    // of this buffer, says its data holds `count` descriptors; each is read as
                    // bytes, unaligned, since the data need not be aligned.
                    let bytes = unsafe { place.read_unaligned() };
                    let descriptor = libc::c_int::from_ne_bytes(bytes);
                    if descriptor >= 0 {
                        carried.push(make(descriptor));
                    }
                }
            }
            // SAFETY: CMSG_NXTHDR reads the present header's length, checked above to end inside
            // the filled part of this buffer, and the message's control bounds, and returns the
            // next header inside this buffer or null.
            header = unsafe { libc::CMSG_NXTHDR(&raw const message, present.as_ptr()) };
        }
        carried
    }
}

fn message_space(data_bytes: usize) -> io::Result<usize> {
    let invalid = |_| io::Error::from(io::ErrorKind::InvalidInput);
    let data_bytes = u32::try_from(data_bytes).map_err(invalid)?;
    // SAFETY: CMSG_SPACE computes a size from its argument and touches no memory.
    let space = unsafe { libc::CMSG_SPACE(data_bytes) };
    usize::try_from(space).map_err(invalid)
}

fn take_installed(descriptor: libc::c_int) -> OwnedFd {
    // SAFETY: called only by receive_one_byte on what the kernel's recvmsg just installed in
    // this process, each once, so no other owner holds it.
    unsafe { OwnedFd::from_raw_fd(descriptor) }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects, clippy::unwrap_used)]

    use super::{
        CONTROL_ALIGNMENT_BYTES, Carried, ControlMessages, OneByte, PROCESS_DESCRIPTOR_MESSAGE,
    };
    use std::mem::size_of;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::net::UnixStream;

    const PASS_PROCESS_DESCRIPTORS: libc::c_int = 76;

    fn control_holding(headers: &[(libc::c_int, libc::c_int, &[libc::c_int])]) -> ControlMessages {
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
        let capacity = bytes.len();
        let words = bytes
            .chunks(CONTROL_ALIGNMENT_BYTES)
            .map(|word| {
                let mut whole = [0_u8; CONTROL_ALIGNMENT_BYTES];
                whole
                    .iter_mut()
                    .zip(word)
                    .for_each(|(to, from)| *to = *from);
                u64::from_ne_bytes(whole)
            })
            .collect();
        ControlMessages { words, capacity }
    }

    fn carried_by(mut control: ControlMessages) -> Vec<Carried> {
        let filled = control.capacity;
        control.carried(filled)
    }

    #[test]
    fn every_descriptor_a_rights_message_carries_is_read() {
        let control = control_holding(&[(libc::SOL_SOCKET, libc::SCM_RIGHTS, &[7, 9, 11])]);
        assert_eq!(
            carried_by(control),
            vec![Carried::Right(7), Carried::Right(9), Carried::Right(11)]
        );
    }

    #[test]
    fn every_descriptor_bearing_message_is_read_and_no_other() {
        let control = control_holding(&[
            (libc::SOL_SOCKET, libc::SCM_CREDENTIALS, &[1, 2, 3]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[5]),
            (libc::SOL_SOCKET, PROCESS_DESCRIPTOR_MESSAGE, &[8]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[6]),
        ]);
        assert_eq!(
            carried_by(control),
            vec![
                Carried::Right(5),
                Carried::ProcessDescriptor(8),
                Carried::Right(6)
            ]
        );
    }

    #[test]
    fn only_the_filled_part_of_the_buffer_is_read() {
        let mut control = control_holding(&[
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[5]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[6]),
        ]);
        let first_message = control.capacity / 2;
        assert_eq!(control.carried(first_message), vec![Carried::Right(5)]);
        assert_eq!(control.carried(0), Vec::new());
    }

    fn control_from_bytes(bytes: &[u8]) -> ControlMessages {
        let words = bytes
            .chunks(CONTROL_ALIGNMENT_BYTES)
            .map(|word| {
                let mut whole = [0_u8; CONTROL_ALIGNMENT_BYTES];
                whole
                    .iter_mut()
                    .zip(word)
                    .for_each(|(to, from)| *to = *from);
                u64::from_ne_bytes(whole)
            })
            .collect();
        ControlMessages {
            words,
            capacity: bytes.len(),
        }
    }

    fn header_claiming(length: usize, descriptor: libc::c_int) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&length.to_ne_bytes());
        bytes.extend_from_slice(&libc::SOL_SOCKET.to_ne_bytes());
        bytes.extend_from_slice(&libc::SCM_RIGHTS.to_ne_bytes());
        bytes.extend_from_slice(&descriptor.to_ne_bytes());
        bytes.resize(bytes.len().next_multiple_of(CONTROL_ALIGNMENT_BYTES), 0);
        bytes
    }

    #[test]
    fn a_header_claiming_more_than_the_buffer_holds_is_not_read_past_it() {
        for claimed in [4096, usize::MAX] {
            let control = control_from_bytes(&header_claiming(claimed, 5));
            assert_eq!(carried_by(control), Vec::new(), "{claimed}");
        }
    }

    #[test]
    fn a_header_shorter_than_itself_ends_the_walk() {
        let mut bytes = header_claiming(0, 5);
        bytes.extend(header_claiming(size_of::<libc::cmsghdr>() + 4, 6));
        assert_eq!(carried_by(control_from_bytes(&bytes)), Vec::new());
    }

    #[test]
    fn a_negative_descriptor_number_is_never_taken() {
        let control = control_holding(&[
            (libc::SOL_SOCKET, PROCESS_DESCRIPTOR_MESSAGE, &[-1]),
            (libc::SOL_SOCKET, libc::SCM_RIGHTS, &[-1, 5]),
        ]);
        assert_eq!(carried_by(control), vec![Carried::Right(5)]);
    }

    #[test]
    fn an_empty_control_buffer_carries_no_descriptor() {
        assert_eq!(carried_by(ControlMessages::of_capacity(0)), Vec::new());
    }

    fn turn_on(socket: &UnixStream, option: libc::c_int) -> std::io::Result<()> {
        let on: libc::c_int = 1;
        let length = libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap();
        // SAFETY: setsockopt reads `length` bytes from `on`, alive for the call, and the
        // socket is open while borrowed.
        let outcome = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const on).cast(),
                length,
            )
        };
        if outcome == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn open_descriptors() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    fn one_descriptor_received_with_option(option: libc::c_int) -> Option<OneByte> {
        let (sender, receiver) = UnixStream::pair().unwrap();
        if turn_on(&receiver, option).is_err() {
            return None;
        }
        let (_read_end, write_end) = std::io::pipe().unwrap();
        super::send_with_one_byte(sender.as_fd(), &[write_end.as_fd()]).unwrap();
        Some(super::receive_one_byte(receiver.as_fd()).unwrap())
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot open a socket")]
    fn a_descriptor_sent_to_a_socket_passing_credentials_is_received_whole() {
        let received = one_descriptor_received_with_option(libc::SO_PASSCRED).unwrap();
        assert!(matches!(
            received,
            OneByte::Arrived { ref descriptors, more_than_fit: false } if descriptors.len() == 1
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot open a socket")]
    fn a_process_descriptor_the_kernel_adds_is_closed_on_receipt() {
        let before = open_descriptors();
        let Some(received) = one_descriptor_received_with_option(PASS_PROCESS_DESCRIPTORS) else {
            return;
        };
        let OneByte::Arrived { descriptors, .. } = received else {
            panic!("the byte arrived");
        };
        assert_eq!(descriptors.len(), 1);
        drop(descriptors);
        assert_eq!(open_descriptors(), before);
    }
}
