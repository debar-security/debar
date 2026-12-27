use std::cell::RefCell;
use std::rc::Rc;

use debar_image::ZipCipher;
use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::ToldOfItsContent;
use crate::object::Object;
use crate::zip::headers::{
    DATA_DESCRIPTOR_MAGIC, ENCRYPTION_HEADER_LENGTH, LOCAL_HEADER_LENGTH, Record,
    SIZES_IN_A_DATA_DESCRIPTOR,
};

const HEADER_BYTES: usize = 12;
const NEWEST_VERSION_CHECKED_BY_TWO_BYTES: u16 = 20;
const DESCRIPTOR_READ: u64 = 8;
const BYTES_PASSED_OVER_AT_ONCE: usize = 16 * 1024;

pub struct EncryptedData<'o> {
    header: [u8; HEADER_BYTES],
    enciphered: Object<'o>,
    check_by_the_format: Option<CheckBytes>,
    told: Vec<ToldOfItsContent>,
    told_checks: Vec<u32>,
}

impl ToldOfItsContent {
    #[must_use]
    pub fn by_a_local_header(local: &Fields<'_>) -> Self {
        Self {
            check: local.u32_at(14),
            modified_at: local.u16_at(10),
        }
    }

    #[must_use]
    pub fn by_a_central_record(central: &Fields<'_>) -> Self {
        Self {
            check: central.u32_at(16),
            modified_at: central.u16_at(12),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckBytes {
    Two([u8; 2]),
    TheLast(u8),
}

impl<'o> EncryptedData<'o> {
    pub fn of(
        record: &Record,
        archive: &Object<'o>,
        data: &Object<'o>,
        told_by_its_listing: Option<ToldOfItsContent>,
    ) -> Result<Option<Self>, InputError> {
        let Some(enciphered) = data.onward_from(ENCRYPTION_HEADER_LENGTH) else {
            return Ok(None);
        };
        let mut header = [0; HEADER_BYTES];
        data.read_at(0, &mut header)?;
        let mut told: Vec<ToldOfItsContent> = told_by_its_listing.into_iter().collect();
        let mut told_checks: Vec<u32> = told.iter().map(|told| told.check).collect();
        let check_by_the_format = if record.header_length == 0 {
            None
        } else {
            let fixed =
                read_within(archive, record.offset, LOCAL_HEADER_LENGTH)?.unwrap_or_default();
            let fields = Fields::of(&fixed);
            let by_its_header = ToldOfItsContent::by_a_local_header(&fields);
            let ToldOfItsContent { check, modified_at } = by_its_header;
            let follows_the_data = record.flags & SIZES_IN_A_DATA_DESCRIPTOR != 0;
            told.push(by_its_header);
            if check != 0 || !follows_the_data {
                told_checks.push(check);
            }
            if follows_the_data && let Some(check) = check_after_the_data(record, archive)? {
                told.push(ToldOfItsContent { check, modified_at });
                told_checks.push(check);
            }
            let [_, _, low, high] = check.to_le_bytes();
            let expected = if follows_the_data {
                modified_at.to_le_bytes()
            } else {
                [low, high]
            };
            let [_, last] = expected;
            Some(if fields.u16_at(4) > NEWEST_VERSION_CHECKED_BY_TWO_BYTES {
                CheckBytes::TheLast(last)
            } else {
                CheckBytes::Two(expected)
            })
        };
        Ok(Some(Self {
            header,
            enciphered,
            check_by_the_format,
            told,
            told_checks,
        }))
    }

    pub fn first_opening_it_by_the_format(
        &self,
        ciphers: impl Iterator<Item = ZipCipher>,
        work: &WorkMeter,
    ) -> Result<Option<Opening>, InputError> {
        let Some(check) = self.check_by_the_format else {
            return Ok(None);
        };
        for keyed in ciphers {
            let (opening, ends) = self.tried(keyed, work)?;
            let [_, last] = ends;
            let opens = match check {
                CheckBytes::Two(both) => ends == both,
                CheckBytes::TheLast(expected) => last == expected,
            };
            if opens {
                return Ok(Some(opening));
            }
        }
        Ok(None)
    }

    pub fn may_open_it(
        &self,
        keyed: ZipCipher,
        work: &WorkMeter,
    ) -> Result<Option<Opening>, InputError> {
        let (opening, [_, last]) = self.tried(keyed, work)?;
        let agrees = self.told.iter().any(|told| {
            let [.., check] = told.check.to_le_bytes();
            let [_, modified_at] = told.modified_at.to_le_bytes();
            last == check || last == modified_at
        });
        Ok(agrees.then_some(opening))
    }

    fn tried(&self, keyed: ZipCipher, work: &WorkMeter) -> Result<(Opening, [u8; 2]), InputError> {
        work.charge_setup_within_the_budget(SetupWork::PasswordTried)?;
        let mut cipher = keyed;
        let mut header = self.header;
        cipher.decipher(&mut header);
        let [.., before_the_last, last] = header;
        Ok((
            Opening {
                keyed,
                past_the_header: cipher,
            },
            [before_the_last, last],
        ))
    }

    pub fn is_told_to_hold(&self, content: u32) -> bool {
        self.told_checks.contains(&content)
    }

    pub fn deciphered(&self, opening: Opening, work: WorkMeter) -> Object<'o> {
        let enciphered = self
            .enciphered
            .clone()
            .read_again_and_metered_by(work.clone());
        Object::kept(
            Rc::new(Deciphered {
                enciphered,
                from_the_start: opening.past_the_header,
                next: RefCell::new(Next {
                    offset: 0,
                    cipher: opening.past_the_header,
                }),
                work: work.clone(),
            }),
            work,
        )
    }
}

fn check_after_the_data(record: &Record, archive: &Object<'_>) -> Result<Option<u32>, InputError> {
    let Some(descriptor) = read_within(archive, record.end(), DESCRIPTOR_READ)? else {
        return Ok(None);
    };
    let at = if descriptor.starts_with(&DATA_DESCRIPTOR_MAGIC) {
        DATA_DESCRIPTOR_MAGIC.len()
    } else {
        0
    };
    Ok(Some(Fields::of(&descriptor).u32_at(at)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opening {
    pub keyed: ZipCipher,
    past_the_header: ZipCipher,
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
            .charge_setup_within_the_budget(SetupWork::Ciphered { bytes })?;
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

    const CONTENT: &[u8] = b"content of a member, twelve and more bytes";
    const ENCIPHERED: [u8; 54] = [
        0x73, 0x6d, 0xc8, 0xcc, 0x27, 0x17, 0x0f, 0x89, 0x53, 0x2f, 0xde, 0xf7, 0xca, 0x33, 0x20,
        0x2f, 0x62, 0x2e, 0x19, 0x6a, 0xbc, 0x75, 0x56, 0x29, 0x53, 0x5d, 0xaa, 0x61, 0x4a, 0x54,
        0xf3, 0x5a, 0xfd, 0xdf, 0x78, 0xd4, 0x1e, 0xeb, 0xf8, 0xca, 0x33, 0x50, 0xbf, 0x3f, 0xf5,
        0xde, 0x03, 0x77, 0x5b, 0x05, 0xb5, 0x61, 0xe2, 0xda,
    ];

    fn encrypted() -> EncryptedData<'static> {
        let data = Object::held(ENCIPHERED.to_vec(), WorkMeter::unlimited());
        EncryptedData::of(&Record::UNREAD, &data, &data, None)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn deciphered_bytes_are_the_same_from_wherever_they_are_read() {
        let work = WorkMeter::unlimited();
        let encrypted = encrypted();
        let (opening, _) = encrypted
            .tried(ZipCipher::keyed_by(b"infected"), &work)
            .unwrap();
        let deciphered = encrypted.deciphered(opening, work);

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

    #[test]
    fn work_that_runs_out_ends_the_trying_of_passwords() {
        let encrypted = encrypted();
        let spent = WorkMeter::allowing(1);
        let tried = (0..1_000)
            .map(|_| encrypted.may_open_it(ZipCipher::keyed_by(b"wrong"), &spent))
            .take_while(Result::is_ok)
            .count();

        assert!(tried < 10, "{tried} passwords tried for one unit of work");
    }
}
