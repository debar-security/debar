const DYNAMIC_BLOCK: u64 = 2;
const BLOCK_START_BITS: u32 = 3;
const SIZES_BITS: u32 = 14;
const LITERAL_LENGTH_SIZE_BITS: u32 = 5;
const DISTANCE_SIZE_BITS: u32 = 5;
const SIZE_MASK: u64 = 0x1f;
const SIZE_GIVING_EVERY_LITERAL_LENGTH: u32 = 286 - 257;
const SIZE_GIVING_EVERY_DISTANCE: u32 = 30 - 1;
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
const DEFLATE_METHOD: u64 = 8;
const WINDOW_BITS_OF_32_KIB: u64 = 7;
const PRESET_DICTIONARY_FLAG: u64 = 0x20;
const HEADER_CHECK_MULTIPLE: u64 = 31;

const fn opens_a_deflate_stream(zlib_header: u64) -> bool {
    let (method_and_window, flags) = (zlib_header & 0xff, zlib_header >> u8::BITS);
    let checked = method_and_window << u8::BITS | flags;
    checked.is_multiple_of(HEADER_CHECK_MULTIPLE)
        && method_and_window & 0xf == DEFLATE_METHOD
        && method_and_window >> 4 <= WINDOW_BITS_OF_32_KIB
        && flags & PRESET_DICTIONARY_FLAG == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockHeader {
    NeedsInput,
    LeftToTheDecoder,
    WillHaveNoEndOfBlockCode,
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

const NO_LENGTH_READ_AS_ONE_BIT: CodeLengthCode = CodeLengthCode { symbol: 0, bits: 1 };

pub struct EndOfBlockCheck {
    bits: u64,
    count: u32,
    zlib_header_unread: bool,
    step: Step,
    lengths: u32,
    steps_not_yet_charged: usize,
    code_length_lengths: [u8; CODE_LENGTH_CODES],
    lookup: Vec<CodeLengthCode>,
}

impl EndOfBlockCheck {
    pub const fn of_a_raw_stream() -> Self {
        Self::of_the_block_after(0, 0)
    }

    pub const fn of_a_zlib_stream() -> Self {
        let mut check = Self::of_a_raw_stream();
        check.zlib_header_unread = true;
        check
    }

    pub const fn of_the_block_after(bits: u64, count: u32) -> Self {
        Self {
            bits,
            count,
            zlib_header_unread: false,
            step: Step::BlockStart,
            lengths: 0,
            steps_not_yet_charged: 0,
            code_length_lengths: [0; CODE_LENGTH_CODES],
            lookup: Vec::new(),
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
            if self.zlib_header_unread {
                let Some(header) = self.taken(ZLIB_HEADER_BITS) else {
                    return BlockHeader::NeedsInput;
                };
                if !opens_a_deflate_stream(header) {
                    return BlockHeader::LeftToTheDecoder;
                }
                self.zlib_header_unread = false;
            }
            self.steps_not_yet_charged = self.steps_not_yet_charged.saturating_add(1);
            match self.stepped() {
                Some(BlockHeader::NeedsInput) if input.len() > 0 => {}
                Some(BlockHeader::NeedsInput) if self.gives_every_code_no_length() => {
                    return BlockHeader::WillHaveNoEndOfBlockCode;
                }
                Some(header) => return header,
                None => {}
            }
        }
    }

    pub const fn steps_to_charge(&mut self) -> usize {
        std::mem::replace(&mut self.steps_not_yet_charged, 0)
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
                let (literal_lengths, distances) = (size(0), size(LITERAL_LENGTH_SIZE_BITS));
                if literal_lengths > SIZE_GIVING_EVERY_LITERAL_LENGTH
                    || distances > SIZE_GIVING_EVERY_DISTANCE
                {
                    return Some(BlockHeader::LeftToTheDecoder);
                }
                self.lengths = literal_lengths
                    .saturating_add(distances)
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
                if self.gives_every_code_no_length() {
                    self.lookup = vec![NO_LENGTH_READ_AS_ONE_BIT; LOOKUP_ENTRIES];
                } else if self.lookup_built().is_none() {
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

    fn gives_every_code_no_length(&self) -> bool {
        let every_code_read = match self.step {
            Step::BlockStart | Step::Sizes => false,
            Step::CodeLengthCodes { read, wanted } => read >= wanted,
            Step::Lengths { .. } => true,
        };
        every_code_read && self.code_length_lengths == [0; CODE_LENGTH_CODES]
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
        self.lookup = vec![CodeLengthCode::default(); LOOKUP_ENTRIES];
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
