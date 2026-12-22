const DYNAMIC_BLOCK: u64 = 2;
const BLOCK_START_BITS: u32 = 3;
const SIZES_BITS: u32 = 14;
const LITERAL_LENGTH_SIZE_BITS: u32 = 5;
const DISTANCE_SIZE_BITS: u32 = 5;
const SIZE_MASK: u64 = 0x1f;
const LEAST_LENGTHS: u32 = 257 + 1;
const LEAST_CODE_LENGTH_CODES: u64 = 4;
const CODE_LENGTH_CODES: usize = 19;
const CODE_LENGTH_CODE_BITS: u32 = 3;
const CODE_LENGTH_ORDER: [usize; CODE_LENGTH_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LONGEST_CODE_LENGTH_CODE: u32 = 7;
const LOOKUP_ENTRIES: usize = 1 << LONGEST_CODE_LENGTH_CODE;
const END_OF_BLOCK: u32 = 256;
const REPEAT_PREVIOUS: u8 = 16;
const REPEAT_ZERO_SHORT: u8 = 17;
const REPEAT_ZERO_LONG: u8 = 18;
const ZLIB_HEADER_BITS: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockHeader {
    NeedsInput,
    LeftToTheDecoder,
    HasNoEndOfBlockCode,
}

#[derive(Clone, Copy)]
enum Step {
    BlockStart,
    Sizes,
    CodeLengthCodes {
        read: usize,
        wanted: usize,
    },
    Lengths {
        symbol: u32,
        previous: u8,
        never_ends: bool,
    },
}

#[derive(Clone, Copy, Default)]
struct CodeLengthCode {
    symbol: u8,
    bits: u32,
}

pub struct EndOfBlockCheck {
    bits: u64,
    count: u32,
    skipped: u32,
    step: Step,
    lengths: u32,
    code_length_lengths: [u8; CODE_LENGTH_CODES],
    lookup: [CodeLengthCode; LOOKUP_ENTRIES],
}

impl EndOfBlockCheck {
    pub const fn of_a_raw_stream() -> Self {
        Self::of_the_block_after(0, 0)
    }

    pub const fn of_a_zlib_stream() -> Self {
        Self {
            skipped: ZLIB_HEADER_BITS,
            ..Self::of_a_raw_stream()
        }
    }

    pub const fn of_the_block_after(bits: u64, count: u32) -> Self {
        Self {
            bits,
            count,
            skipped: 0,
            step: Step::BlockStart,
            lengths: 0,
            code_length_lengths: [0; CODE_LENGTH_CODES],
            lookup: [CodeLengthCode { symbol: 0, bits: 0 }; LOOKUP_ENTRIES],
        }
    }

    pub fn read(&mut self, input: &[u8]) -> BlockHeader {
        let mut input = input.iter();
        loop {
            while self.count <= u64::BITS - u8::BITS
                && let Some(byte) = input.next()
            {
                self.bits |= u64::from(*byte).wrapping_shl(self.count);
                self.count = self.count.saturating_add(u8::BITS);
            }
            if self.skipped > 0 {
                let Some(_) = self.taken(self.skipped) else {
                    return BlockHeader::NeedsInput;
                };
                self.skipped = 0;
            }
            match self.stepped() {
                Some(BlockHeader::NeedsInput) if input.len() > 0 => {}
                Some(header) => return header,
                None => {}
            }
        }
    }

    fn peeked(&self, count: u32) -> Option<u64> {
        (self.count >= count).then(|| self.bits & 1u64.wrapping_shl(count).wrapping_sub(1))
    }

    fn taken(&mut self, count: u32) -> Option<u64> {
        let value = self.peeked(count)?;
        self.bits = self.bits.wrapping_shr(count);
        self.count = self.count.saturating_sub(count);
        Some(value)
    }

    fn stepped(&mut self) -> Option<BlockHeader> {
        match self.step {
            Step::BlockStart => {
                let Some(start) = self.taken(BLOCK_START_BITS) else {
                    return Some(BlockHeader::NeedsInput);
                };
                if start >> 1 != DYNAMIC_BLOCK {
                    return Some(BlockHeader::LeftToTheDecoder);
                }
                self.step = Step::Sizes;
            }
            Step::Sizes => {
                let Some(sizes) = self.taken(SIZES_BITS) else {
                    return Some(BlockHeader::NeedsInput);
                };
                let size = |shift: u32| u32::try_from(sizes >> shift & SIZE_MASK).unwrap_or(0);
                self.lengths = size(0)
                    .saturating_add(size(LITERAL_LENGTH_SIZE_BITS))
                    .saturating_add(LEAST_LENGTHS);
                let codes = (sizes >> (LITERAL_LENGTH_SIZE_BITS + DISTANCE_SIZE_BITS))
                    .saturating_add(LEAST_CODE_LENGTH_CODES);
                self.step = Step::CodeLengthCodes {
                    read: 0,
                    wanted: usize::try_from(codes).unwrap_or(CODE_LENGTH_CODES),
                };
            }
            Step::CodeLengthCodes { read, wanted } if read < wanted => {
                let Some(bits) = self.taken(CODE_LENGTH_CODE_BITS) else {
                    return Some(BlockHeader::NeedsInput);
                };
                if let Some(length) = CODE_LENGTH_ORDER
                    .get(read)
                    .and_then(|symbol| self.code_length_lengths.get_mut(*symbol))
                {
                    *length = u8::try_from(bits).unwrap_or(0);
                }
                self.step = Step::CodeLengthCodes {
                    read: read.saturating_add(1),
                    wanted,
                };
            }
            Step::CodeLengthCodes { .. } => {
                if self.lookup_built().is_none() {
                    return Some(BlockHeader::LeftToTheDecoder);
                }
                self.step = Step::Lengths {
                    symbol: 0,
                    previous: 0,
                    never_ends: false,
                };
            }
            Step::Lengths {
                symbol,
                previous,
                never_ends,
            } => return self.lengths_read(symbol, previous, never_ends),
        }
        None
    }

    fn lengths_read(&mut self, symbol: u32, previous: u8, never_ends: bool) -> Option<BlockHeader> {
        let at = usize::try_from(self.bits).unwrap_or(usize::MAX) & (LOOKUP_ENTRIES - 1);
        let code = self.lookup.get(at).copied().unwrap_or_default();
        let (extra_bits, least_repeats) = match code.symbol {
            REPEAT_PREVIOUS => (2, 3),
            REPEAT_ZERO_SHORT => (3, 3),
            REPEAT_ZERO_LONG => (7, 11),
            _ => (0, 1),
        };
        let Some(read) = self.taken(code.bits.saturating_add(extra_bits)) else {
            return Some(BlockHeader::NeedsInput);
        };
        let repeats = u32::try_from(read.wrapping_shr(code.bits))
            .unwrap_or(0)
            .saturating_add(least_repeats);
        let length = match code.symbol {
            REPEAT_PREVIOUS if symbol == 0 => return Some(BlockHeader::LeftToTheDecoder),
            REPEAT_PREVIOUS => previous,
            REPEAT_ZERO_SHORT | REPEAT_ZERO_LONG => 0,
            length => length,
        };
        let next = symbol.saturating_add(repeats);
        if !never_ends && next > END_OF_BLOCK && length > 0 {
            return Some(BlockHeader::LeftToTheDecoder);
        }
        if next > self.lengths {
            return Some(BlockHeader::LeftToTheDecoder);
        }
        if next == self.lengths {
            return Some(BlockHeader::HasNoEndOfBlockCode);
        }
        self.step = Step::Lengths {
            symbol: next,
            previous: length,
            never_ends: next > END_OF_BLOCK,
        };
        None
    }

    fn lookup_built(&mut self) -> Option<()> {
        let mut filled = 0usize;
        let mut code = 0u32;
        for bits in 1..=LONGEST_CODE_LENGTH_CODE {
            code = code.checked_mul(2)?;
            for (symbol, length) in (0u8..).zip(self.code_length_lengths) {
                if u32::from(length) != bits {
                    continue;
                }
                let first = usize::try_from(
                    code.reverse_bits()
                        .checked_shr(u32::BITS.checked_sub(bits)?)?,
                )
                .ok()?;
                if code >= 1u32.checked_shl(bits)? {
                    return None;
                }
                for entry in self
                    .lookup
                    .iter_mut()
                    .skip(first)
                    .step_by(1usize.checked_shl(bits)?)
                {
                    *entry = CodeLengthCode { symbol, bits };
                    filled = filled.checked_add(1)?;
                }
                code = code.checked_add(1)?;
            }
        }
        (filled == LOOKUP_ENTRIES).then_some(())
    }
}
