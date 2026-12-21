use std::io::{self, Write as _};

use flate2::Compression;
use flate2::write::DeflateEncoder;

const FRAME_BYTES: usize = 32 * 1024;
const FINAL_STORED_BLOCK: u8 = 1;
const LONGEST_CODE: usize = 15;
const FULL_TABLE: u32 = 1 << LONGEST_CODE;
const END_OF_BLOCK: u16 = 256;
const FIRST_LENGTH_SYMBOL: u16 = 257;
const STORED_BLOCK: u32 = 0;
const FIXED_BLOCK: u32 = 1;
const DYNAMIC_BLOCK: u32 = 2;
const FIXED_DISTANCE_SYMBOLS: usize = 32;
const REPEAT_PREVIOUS: u16 = 16;
const REPEAT_ZERO_SHORT: u16 = 17;
const REPEAT_ZERO_LONG: u16 = 18;
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LENGTH_BASES: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA_BITS: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASES: [u32; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA_BITS: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

pub(super) fn mszip_deflated(frame: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(frame)?;
    let deflated = encoder.finish()?;
    if inflated_with_full_tables(&deflated).as_deref() == Some(frame) {
        return Ok(deflated);
    }
    let length = u16::try_from(frame.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "an MSZIP frame holds at most 32 KiB",
        )
    })?;
    let stored = [
        [FINAL_STORED_BLOCK].as_slice(),
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        frame,
    ]
    .concat();
    if inflated_with_full_tables(&stored).as_deref() == Some(frame) {
        Ok(stored)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the MSZIP frame does not inflate back to its bytes",
        ))
    }
}

fn inflated_with_full_tables(deflated: &[u8]) -> Option<Vec<u8>> {
    let mut inflating = Inflating {
        bits: Bits {
            bytes: deflated,
            at: 0,
        },
        out: Vec::new(),
    };
    loop {
        let last = inflating.bits.take(1)? == 1;
        match inflating.bits.take(2)? {
            STORED_BLOCK => inflating.stored()?,
            FIXED_BLOCK => {
                let (literal, distance) = fixed_codes()?;
                inflating.coded(&literal, &distance)?;
            }
            DYNAMIC_BLOCK => {
                let (literal, distance) = dynamic_codes(&mut inflating.bits)?;
                inflating.coded(&literal, &distance)?;
            }
            _ => return None,
        }
        if last {
            return Some(inflating.out);
        }
    }
}

fn fixed_codes() -> Option<(Code, Code)> {
    let literal: Vec<u8> = (0..288u16)
        .map(|symbol| match symbol {
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        })
        .collect();
    Some((
        Code::full(&literal)?,
        Code::full(&[5; FIXED_DISTANCE_SYMBOLS])?,
    ))
}

fn dynamic_codes(bits: &mut Bits<'_>) -> Option<(Code, Code)> {
    let literal_count = usize::try_from(bits.take(5)?.checked_add(257)?).ok()?;
    let distance_count = usize::try_from(bits.take(5)?.checked_add(1)?).ok()?;
    let length_count = usize::try_from(bits.take(4)?.checked_add(4)?).ok()?;
    let mut code_length_lengths = [0u8; CODE_LENGTH_ORDER.len()];
    for symbol in CODE_LENGTH_ORDER.iter().take(length_count) {
        *code_length_lengths.get_mut(*symbol)? = u8::try_from(bits.take(3)?).ok()?;
    }
    let code_length_code = Code::full(&code_length_lengths)?;
    let total = literal_count.checked_add(distance_count)?;
    let mut lengths: Vec<u8> = Vec::with_capacity(total);
    let mut last_literal_length = 0u8;
    while lengths.len() < total {
        let (run, length) = match code_length_code.decode(bits)? {
            REPEAT_PREVIOUS => (bits.take(2)?.checked_add(3)?, last_literal_length),
            REPEAT_ZERO_SHORT => (bits.take(3)?.checked_add(3)?, 0),
            REPEAT_ZERO_LONG => (bits.take(7)?.checked_add(11)?, 0),
            literal => {
                last_literal_length = u8::try_from(literal).ok()?;
                (1, last_literal_length)
            }
        };
        let filled = lengths.len().checked_add(usize::try_from(run).ok()?)?;
        if filled > total {
            return None;
        }
        lengths.resize(filled, length);
    }
    let (literal, distance) = lengths.split_at(literal_count);
    Some((Code::full(literal)?, Code::full(distance)?))
}

struct Inflating<'b> {
    bits: Bits<'b>,
    out: Vec<u8>,
}

impl Inflating<'_> {
    fn put(&mut self, byte: u8) -> Option<()> {
        if self.out.len() >= FRAME_BYTES {
            return None;
        }
        self.out.push(byte);
        Some(())
    }

    fn stored(&mut self) -> Option<()> {
        self.bits.at = self.bits.at.checked_add(7)? & !7;
        let length = self.bits.take(16)?;
        let complement = self.bits.take(16)?;
        if length != !complement & 0xffff {
            return None;
        }
        for _ in 0..length {
            let byte = u8::try_from(self.bits.take(8)?).ok()?;
            self.put(byte)?;
        }
        Some(())
    }

    fn coded(&mut self, literal: &Code, distance: &Code) -> Option<()> {
        loop {
            let symbol = literal.decode(&mut self.bits)?;
            if symbol < END_OF_BLOCK {
                self.put(u8::try_from(symbol).ok()?)?;
                continue;
            }
            if symbol == END_OF_BLOCK {
                return Some(());
            }
            let length_code = usize::from(symbol.checked_sub(FIRST_LENGTH_SYMBOL)?);
            let length = LENGTH_BASES
                .get(length_code)?
                .checked_add(self.bits.take(*LENGTH_EXTRA_BITS.get(length_code)?)?)?;
            let distance_code = usize::from(distance.decode(&mut self.bits)?);
            let back = DISTANCE_BASES
                .get(distance_code)?
                .checked_add(self.bits.take(*DISTANCE_EXTRA_BITS.get(distance_code)?)?)?;
            let mut from = self.out.len().checked_sub(usize::try_from(back).ok()?)?;
            for _ in 0..length {
                let byte = *self.out.get(from)?;
                self.put(byte)?;
                from = from.checked_add(1)?;
            }
        }
    }
}

struct Code {
    count_of_length: [u32; LONGEST_CODE + 1],
    symbols: Vec<u16>,
}

impl Code {
    fn full(lengths: &[u8]) -> Option<Self> {
        let mut count_of_length = [0u32; LONGEST_CODE + 1];
        let mut filled = 0u32;
        for length in lengths.iter().filter(|length| **length > 0) {
            let count = count_of_length.get_mut(usize::from(*length))?;
            *count = count.checked_add(1)?;
            filled = filled.checked_add(FULL_TABLE.checked_shr(u32::from(*length))?)?;
        }
        if filled != FULL_TABLE {
            return None;
        }
        let mut symbols = Vec::with_capacity(lengths.len());
        for length in 1..=LONGEST_CODE {
            for (symbol, _) in lengths
                .iter()
                .enumerate()
                .filter(|(_, of)| usize::from(**of) == length)
            {
                symbols.push(u16::try_from(symbol).ok()?);
            }
        }
        Some(Self {
            count_of_length,
            symbols,
        })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Option<u16> {
        let mut code = 0u32;
        let mut first = 0u32;
        let mut index = 0u32;
        for count in self.count_of_length.iter().skip(1) {
            code |= bits.take(1)?;
            let past_the_length = first.checked_add(*count)?;
            if code < past_the_length {
                let at = index.checked_add(code.checked_sub(first)?)?;
                return self.symbols.get(usize::try_from(at).ok()?).copied();
            }
            index = index.checked_add(*count)?;
            first = past_the_length.checked_shl(1)?;
            code = code.checked_shl(1)?;
        }
        None
    }
}

struct Bits<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl Bits<'_> {
    fn take(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for place in 0..count {
            let byte = self.bytes.get(self.at.checked_shr(3)?)?;
            let bit = u32::from(byte.checked_shr(u32::try_from(self.at & 7).ok()?)? & 1);
            value |= bit.checked_shl(place)?;
            self.at = self.at.checked_add(1)?;
        }
        Some(value)
    }
}
