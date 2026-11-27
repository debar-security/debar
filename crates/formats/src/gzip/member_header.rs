use debar_platform::input::InputError;
use flate2::Crc;

use crate::compressed_bits::CompressedBytes;

const MAGIC: [u8; 2] = [0x1f, 0x8b];
const DEFLATED: u8 = 8;
const HEADER_CHECK: u8 = 0x02;
const EXTRA_FIELD: u8 = 0x04;
const ORIGINAL_NAME: u8 = 0x08;
const COMMENT: u8 = 0x10;
const RESERVED_FLAGS: u8 = 0xe0;
const TIME_AND_SYSTEM_BYTES: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberHeader {
    Read,
    Damaged,
    InputEnded,
}

pub fn read_member_header(input: &mut CompressedBytes<'_>) -> Result<MemberHeader, InputError> {
    let mut header = HeaderBytes {
        input,
        check: Crc::new(),
    };
    Ok(match header.read()? {
        Some(true) => MemberHeader::Read,
        Some(false) => MemberHeader::Damaged,
        None => MemberHeader::InputEnded,
    })
}

struct HeaderBytes<'i, 'o> {
    input: &'i mut CompressedBytes<'o>,
    check: Crc,
}

impl HeaderBytes<'_, '_> {
    fn read(&mut self) -> Result<Option<bool>, InputError> {
        for wanted in MAGIC {
            let Some(byte) = self.byte()? else {
                return Ok(None);
            };
            if byte != wanted {
                return Ok(Some(false));
            }
        }
        let (Some(method), Some(flags)) = (self.byte()?, self.byte()?) else {
            return Ok(None);
        };
        if method != DEFLATED || flags & RESERVED_FLAGS != 0 {
            return Ok(Some(false));
        }
        if !self.skip(TIME_AND_SYSTEM_BYTES)? {
            return Ok(None);
        }
        if flags & EXTRA_FIELD != 0 {
            let (Some(low), Some(high)) = (self.byte()?, self.byte()?) else {
                return Ok(None);
            };
            if !self.skip(u32::from(u16::from_le_bytes([low, high])))? {
                return Ok(None);
            }
        }
        for zero_ended in [ORIGINAL_NAME, COMMENT] {
            if flags & zero_ended != 0 && !self.skip_past_a_zero()? {
                return Ok(None);
            }
        }
        if flags & HEADER_CHECK != 0 {
            let expected = self.check.sum() & 0xffff;
            let (Some(low), Some(high)) = (self.byte()?, self.byte()?) else {
                return Ok(None);
            };
            if u32::from(u16::from_le_bytes([low, high])) != expected {
                return Ok(Some(false));
            }
        }
        Ok(Some(true))
    }

    fn byte(&mut self) -> Result<Option<u8>, InputError> {
        let byte = self.input.next_byte()?;
        if let Some(byte) = byte {
            self.check.update(&[byte]);
        }
        Ok(byte)
    }

    fn skip(&mut self, count: u32) -> Result<bool, InputError> {
        for _ in 0..count {
            if self.byte()?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn skip_past_a_zero(&mut self) -> Result<bool, InputError> {
        loop {
            match self.byte()? {
                None => return Ok(false),
                Some(0) => return Ok(true),
                Some(_) => {}
            }
        }
    }
}
