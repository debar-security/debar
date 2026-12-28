use std::cell::RefCell;
use std::rc::Rc;

use debar_image::{ArchivePasswords, ZipCipher};
use debar_matching::{CipherWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;
use crate::object::Object;

const HEADER_BYTES: usize = 12;
pub const ENCRYPTION_HEADER_LENGTH: u64 = 12;
const NEWEST_VERSION_CHECKED_BY_TWO_BYTES: u16 = 20;
const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;
const BYTES_PASSED_OVER_AT_ONCE: usize = 16 * 1024;

pub type EncryptionHeader = [u8; HEADER_BYTES];
pub type HeaderEnd = [u8; 2];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckBytes {
    Two([u8; 2]),
    TheLast(u8),
}

impl CheckBytes {
    pub fn told_by(local_header: &Fields<'_>) -> Self {
        let [_, _, low, high] = local_header.u32_at(14).to_le_bytes();
        let expected = if local_header.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0 {
            local_header.u16_at(10).to_le_bytes()
        } else {
            [low, high]
        };
        let [_, last] = expected;
        if local_header.u16_at(4) > NEWEST_VERSION_CHECKED_BY_TWO_BYTES {
            Self::TheLast(last)
        } else {
            Self::Two(expected)
        }
    }

    pub fn pass(self, end: HeaderEnd) -> bool {
        let [_, last] = end;
        match self {
            Self::Two(both) => end == both,
            Self::TheLast(expected) => last == expected,
        }
    }

    pub const fn last(self) -> u8 {
        match self {
            Self::Two([_, last]) | Self::TheLast(last) => last,
        }
    }
}

pub fn ends_with_each(
    header: EncryptionHeader,
    passwords: &ArchivePasswords<'_>,
    work: &WorkMeter,
) -> Result<Rc<[HeaderEnd]>, InputError> {
    let mut ends = Vec::with_capacity(passwords.count());
    for mut cipher in passwords.ciphers_in_the_order_tried() {
        work.charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::PasswordTried))?;
        let mut deciphered = header;
        cipher.decipher(&mut deciphered);
        let [.., before_the_last, last] = deciphered;
        ends.push([before_the_last, last]);
    }
    Ok(ends.into())
}

pub struct EncryptedData<'o> {
    pub header: EncryptionHeader,
    enciphered: Object<'o>,
}

impl<'o> EncryptedData<'o> {
    pub fn of(data: &Object<'o>) -> Result<Option<Self>, InputError> {
        let Some(enciphered) = data.onward_from(ENCRYPTION_HEADER_LENGTH) else {
            return Ok(None);
        };
        let mut header = [0; HEADER_BYTES];
        data.read_at(0, &mut header)?;
        Ok(Some(Self { header, enciphered }))
    }

    pub fn deciphered_by(&self, keyed: ZipCipher, work: WorkMeter) -> Object<'o> {
        let mut past_the_header = keyed;
        let mut header = self.header;
        past_the_header.decipher(&mut header);
        let enciphered = self
            .enciphered
            .clone()
            .read_again_and_metered_by(work.clone());
        Object::kept(
            Rc::new(Deciphered {
                enciphered,
                from_the_start: past_the_header,
                next: RefCell::new(Next {
                    offset: 0,
                    cipher: past_the_header,
                }),
                work: work.clone(),
            }),
            work,
        )
    }
}

struct Deciphered<'o> {
    enciphered: Object<'o>,
    from_the_start: ZipCipher,
    next: RefCell<Next>,
    work: WorkMeter,
}

struct Next {
    offset: u64,
    cipher: ZipCipher,
}

impl Deciphered<'_> {
    fn go_on(&self, next: &mut Next, into: &mut [u8]) -> Result<(), InputError> {
        let bytes = u64::try_from(into.len()).unwrap_or(u64::MAX);
        self.enciphered.read_at(next.offset, into)?;
        self.work
            .charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Ciphered { bytes }))?;
        next.cipher.decipher(into);
        next.offset = next.offset.saturating_add(bytes);
        Ok(())
    }
}

impl ObjectBytes for Deciphered<'_> {
    fn length(&self) -> u64 {
        self.enciphered.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut next = self.next.borrow_mut();
        if offset < next.offset {
            *next = Next {
                offset: 0,
                cipher: self.from_the_start,
            };
        }
        let mut passed_over = Vec::new();
        while next.offset < offset {
            let left = usize::try_from(offset.saturating_sub(next.offset)).unwrap_or(usize::MAX);
            passed_over.resize(left.min(BYTES_PASSED_OVER_AT_ONCE), 0);
            self.go_on(&mut next, &mut passed_over)?;
        }
        self.go_on(&mut next, into)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::little_endian::read_within;

    const CONTENT: &[u8] = b"content of a member, twelve and more bytes";
    const ENCIPHERED: [u8; 54] = [
        0x73, 0x6d, 0xc8, 0xcc, 0x27, 0x17, 0x0f, 0x89, 0x53, 0x2f, 0xde, 0xf7, 0xca, 0x33, 0x20,
        0x2f, 0x62, 0x2e, 0x19, 0x6a, 0xbc, 0x75, 0x56, 0x29, 0x53, 0x5d, 0xaa, 0x61, 0x4a, 0x54,
        0xf3, 0x5a, 0xfd, 0xdf, 0x78, 0xd4, 0x1e, 0xeb, 0xf8, 0xca, 0x33, 0x50, 0xbf, 0x3f, 0xf5,
        0xde, 0x03, 0x77, 0x5b, 0x05, 0xb5, 0x61, 0xe2, 0xda,
    ];

    fn encrypted() -> EncryptedData<'static> {
        let data = Object::held(ENCIPHERED.to_vec(), WorkMeter::unlimited());
        EncryptedData::of(&data).unwrap().unwrap()
    }

    #[test]
    fn deciphered_bytes_are_the_same_from_wherever_they_are_read() {
        let deciphered =
            encrypted().deciphered_by(ZipCipher::keyed_by(b"infected"), WorkMeter::unlimited());

        assert_eq!(read_within(&deciphered, 0, 42).unwrap().unwrap(), CONTENT);
        for (offset, length) in [(20, 5), (3, 9), (12, 30), (0, 1), (41, 1), (40, 0)] {
            let from = usize::try_from(offset).unwrap();
            let length_read = usize::try_from(length).unwrap();
            assert_eq!(
                read_within(&deciphered, offset, length).unwrap().unwrap(),
                CONTENT.get(from..from + length_read).unwrap()
            );
        }
    }

    #[test]
    fn as_many_bytes_are_read_as_stand_before_the_content() {
        assert_eq!(
            u64::try_from(HEADER_BYTES).unwrap(),
            ENCRYPTION_HEADER_LENGTH
        );
    }
}
