use std::io::{self, Read};

const CLEAR_CODE: u16 = 256;
const END_CODE: u16 = 257;
const FIRST_FREE_CODE: u16 = 258;
const TABLE_ENTRIES: u16 = 4096;
const NARROWEST_CODE_BITS: u32 = 9;
const WIDEST_CODE_BITS: u32 = 12;
const CODES_BEFORE_THE_WIDTH_SWITCH: u16 = 2;
const WALKED_AT_ONCE: usize = 4096;

pub(crate) fn clear_codes_in(stream: impl Read) -> io::Result<u64> {
    let mut codes = Codes {
        bytes: io::BufReader::with_capacity(WALKED_AT_ONCE, stream).bytes(),
        held: 0,
        held_bits: 0,
    };
    let mut table = Table::restarted();
    let mut clear_codes: u64 = 0;
    while let Some(code) = codes.next(table.width)? {
        match code {
            CLEAR_CODE => {
                clear_codes = clear_codes.saturating_add(1);
                table = Table::restarted();
            }
            END_CODE => break,
            _ if table.refuses(code) => break,
            _ => table.take(),
        }
    }
    Ok(clear_codes)
}

struct Table {
    width: u32,
    next_code: u16,
    awaiting_its_first_code: bool,
}

impl Table {
    const fn restarted() -> Self {
        Self {
            width: NARROWEST_CODE_BITS,
            next_code: FIRST_FREE_CODE,
            awaiting_its_first_code: true,
        }
    }

    const fn refuses(&self, code: u16) -> bool {
        if self.awaiting_its_first_code {
            code >= self.next_code
        } else {
            code > self.next_code
        }
    }

    fn take(&mut self) {
        if self.awaiting_its_first_code {
            self.awaiting_its_first_code = false;
            return;
        }
        if self.next_code >= TABLE_ENTRIES {
            return;
        }
        let switch_at = (1_u16 << self.width).saturating_sub(CODES_BEFORE_THE_WIDTH_SWITCH);
        if self.next_code >= switch_at && self.width < WIDEST_CODE_BITS {
            self.width = self.width.saturating_add(1);
        }
        self.next_code = self.next_code.saturating_add(1);
    }
}

struct Codes<R> {
    bytes: io::Bytes<io::BufReader<R>>,
    held: u32,
    held_bits: u32,
}

impl<R: Read> Codes<R> {
    fn next(&mut self, width: u32) -> io::Result<Option<u16>> {
        while self.held_bits < width {
            let Some(byte) = self.bytes.next().transpose()? else {
                return Ok(None);
            };
            self.held = (self.held << 8) | u32::from(byte);
            self.held_bits = self.held_bits.saturating_add(8);
        }
        self.held_bits = self.held_bits.saturating_sub(width);
        let code = (self.held >> self.held_bits) & low_bits(width);
        self.held &= low_bits(self.held_bits);
        Ok(Some(u16::try_from(code).unwrap_or(u16::MAX)))
    }
}

const fn low_bits(count: u32) -> u32 {
    (1_u32 << count).wrapping_sub(1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::fmt::Write as _;

    use super::clear_codes_in;

    fn packed(codes: &[(u16, u32)]) -> Vec<u8> {
        let mut bits = String::new();
        for (code, width) in codes {
            let width = usize::try_from(*width).unwrap();
            write!(bits, "{code:0width$b}").unwrap();
        }
        while !bits.len().is_multiple_of(8) {
            bits.push('0');
        }
        bits.as_bytes()
            .chunks(8)
            .map(|byte| u8::from_str_radix(std::str::from_utf8(byte).unwrap(), 2).unwrap())
            .collect()
    }

    #[test]
    fn counts_every_clear_code_until_the_end_code() {
        let stream = packed(&[
            (256, 9),
            (256, 9),
            (65, 9),
            (66, 9),
            (256, 9),
            (257, 9),
            (256, 9),
        ]);
        assert_eq!(clear_codes_in(stream.as_slice()).unwrap(), 3);
    }

    #[test]
    fn stops_at_a_code_the_table_does_not_hold() {
        let stream = packed(&[(256, 9), (300, 9), (256, 9)]);
        assert_eq!(clear_codes_in(stream.as_slice()).unwrap(), 1);
    }

    #[test]
    fn widens_its_codes_one_code_before_the_table_outgrows_them() {
        let mut codes = vec![(256, 9), (65, 9)];
        codes.extend(std::iter::repeat_n((65, 9), 253));
        codes.extend(std::iter::repeat_n((65, 10), 3));
        codes.push((256, 10));
        codes.push((256, 9));
        assert_eq!(clear_codes_in(packed(&codes).as_slice()).unwrap(), 3);
    }
}
