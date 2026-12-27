use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

pub const FIRST_HEADER_BYTES: u64 = 28;
pub const CHECKSUM_BYTES: u64 = 4;
const HEADER: usize = 28;
pub const FLAGS_BYTES: u64 = 4;
const FLAGS_AND_MARK: usize = 20;
pub const MARK: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
const WITHOUT_A_CHECKSUM: u32 = 4;
const EVERY_FLAG_WRITTEN: u32 = 0x1f;

pub fn starts_with_a_first_header(object: &dyn ObjectBytes) -> Result<bool, InputError> {
    if object.length() < FIRST_HEADER_BYTES {
        return Ok(false);
    }
    let mut start = [0; FLAGS_AND_MARK];
    object.read_at(0, &mut start)?;
    Ok(start.ends_with(MARK))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstHeader {
    pub header_length: u32,
    pub stated: u32,
    pub present: u64,
    is_checksummed: bool,
    has_only_known_flags: bool,
}

impl FirstHeader {
    pub fn read(installer: &Object<'_>) -> Result<Option<Self>, InputError> {
        let present = installer.length();
        if present < FIRST_HEADER_BYTES {
            return Ok(None);
        }
        let mut header = [0; HEADER];
        installer.read_at(0, &mut header)?;
        let [f0, f1, f2, f3, .., h0, h1, h2, h3, s0, s1, s2, s3] = header;
        let flags = u32::from_le_bytes([f0, f1, f2, f3]);
        Ok(Some(Self {
            header_length: u32::from_le_bytes([h0, h1, h2, h3]),
            stated: u32::from_le_bytes([s0, s1, s2, s3]),
            present,
            is_checksummed: flags & WITHOUT_A_CHECKSUM == 0,
            has_only_known_flags: flags <= EVERY_FLAG_WRITTEN,
        }))
    }

    pub fn may_state_blocks(&self) -> bool {
        u64::from(self.stated) > FIRST_HEADER_BYTES.saturating_add(CHECKSUM_BYTES)
    }

    pub const fn has_only_known_flags(&self) -> bool {
        self.has_only_known_flags
    }

    pub fn is_cut_short(&self) -> bool {
        self.present < u64::from(self.stated)
    }

    pub fn end(&self) -> u64 {
        if self.may_state_blocks() {
            u64::from(self.stated).min(self.present)
        } else {
            self.present
        }
    }

    pub fn ends_with_a_checksum(&self) -> bool {
        self.is_checksummed && self.may_state_blocks() && !self.is_cut_short()
    }

    pub fn blocks(&self) -> ObjectWindow {
        let end = if self.ends_with_a_checksum() {
            self.end().saturating_sub(CHECKSUM_BYTES)
        } else {
            self.end()
        };
        ObjectWindow {
            offset: FIRST_HEADER_BYTES,
            length: end.saturating_sub(FIRST_HEADER_BYTES),
        }
    }

    pub fn length_the_reference_counts_down(&self) -> u32 {
        let whole =
            u32::try_from(self.present).map_or(self.stated, |present| present.min(self.stated));
        whole.wrapping_sub(u32::try_from(FIRST_HEADER_BYTES).unwrap_or(0))
    }
}
