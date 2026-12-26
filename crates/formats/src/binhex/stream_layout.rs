use crate::module::ObjectWindow;

pub const CHECK_BYTES: u64 = 2;
const FIELDS_AFTER_THE_NAME: usize = 1 + 4 + 4 + 2;
const LENGTHS_AND_CHECK: usize = 4 + 4 + 2;
pub const HEADER_BYTES_BESIDE_THE_NAME: usize = 1 + FIELDS_AFTER_THE_NAME + LENGTHS_AND_CHECK;
const POLYNOMIAL: u16 = 0x1021;
const CHECK_OF_A_BYTE: [u16; 256] = checks_of_each_byte();

#[expect(clippy::indexing_slicing)]
const fn checks_of_each_byte() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut at = 0usize;
    let mut byte = 0u16;
    while at < table.len() {
        let mut check = byte << 8;
        let mut bit = 0u8;
        while bit < 8 {
            let carries = check & 0x8000 != 0;
            check <<= 1;
            if carries {
                check ^= POLYNOMIAL;
            }
            bit = bit.saturating_add(1);
        }
        table[at] = check;
        at = at.saturating_add(1);
        byte = byte.saturating_add(1);
    }
    table
}

fn check_after(check: u16, bytes: &[u8]) -> u16 {
    bytes.iter().fold(check, |check, byte| {
        let [high, low] = check.to_be_bytes();
        let next = CHECK_OF_A_BYTE
            .get(usize::from(high ^ byte))
            .copied()
            .unwrap_or(0);
        u16::from_be_bytes([low, 0]) ^ next
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub length: usize,
    pub data_fork: u32,
    pub resource_fork: u32,
}

impl Header {
    pub fn length_at_the_start_of(decoded: &[u8]) -> Option<usize> {
        decoded
            .first()
            .map(|name| usize::from(*name).saturating_add(HEADER_BYTES_BESIDE_THE_NAME))
    }

    pub fn at_the_start_of(decoded: &[u8]) -> Option<Self> {
        let length = Self::length_at_the_start_of(decoded)?;
        let header = decoded.get(..length)?;
        let lengths = header.last_chunk::<LENGTHS_AND_CHECK>()?;
        let (data_fork, after) = lengths.split_first_chunk::<4>()?;
        Some(Self {
            length,
            data_fork: u32::from_be_bytes(*data_fork),
            resource_fork: u32::from_be_bytes(*after.first_chunk::<4>()?),
        })
    }

    pub const fn names_a_fork(&self) -> bool {
        self.data_fork > 0 || self.resource_fork > 0
    }

    pub fn data_window(&self) -> ObjectWindow {
        ObjectWindow {
            offset: u64::try_from(self.length).unwrap_or(u64::MAX),
            length: u64::from(self.data_fork),
        }
    }

    pub fn resource_window(&self) -> ObjectWindow {
        ObjectWindow {
            offset: self.data_window().end().saturating_add(CHECK_BYTES),
            length: u64::from(self.resource_fork),
        }
    }

    pub fn stream_bytes(&self) -> u64 {
        self.resource_window().end().saturating_add(CHECK_BYTES)
    }
}

pub fn holds_its_check(checked: &[u8]) -> bool {
    check_after(0, checked) == 0
}

pub struct Checks {
    ends: [u64; 3],
    section: usize,
    at: u64,
    check: u16,
    one_failed: bool,
}

impl Checks {
    pub fn of(header: Header) -> Self {
        Self {
            ends: [
                header.data_window().offset,
                header.resource_window().offset,
                header.stream_bytes(),
            ],
            section: 0,
            at: 0,
            check: 0,
            one_failed: false,
        }
    }

    pub fn read_on(&mut self, decoded: &[u8]) {
        let mut left = decoded;
        while let Some(end) = self.ends.get(self.section) {
            let wanted = usize::try_from(end.saturating_sub(self.at)).unwrap_or(usize::MAX);
            let (section, after) = left.split_at_checked(wanted).unwrap_or((left, &[]));
            self.check = check_after(self.check, section);
            self.at = self
                .at
                .saturating_add(u64::try_from(section.len()).unwrap_or(u64::MAX));
            if self.at < *end {
                return;
            }
            self.one_failed |= self.check != 0;
            self.check = 0;
            self.section = self.section.saturating_add(1);
            left = after;
        }
    }

    pub const fn were_all_reached(&self) -> bool {
        self.section >= self.ends.len()
    }

    pub const fn one_failed(&self) -> bool {
        self.one_failed
    }
}
