const BYTES_OF_A_FLUSHED_BLOCK_AND_A_LINE_END: usize = 4;
const LINE_ENDS: [&[u8]; 4] = [b"", b"\r\n", b"\n", b"\r"];
const BITS_OPENING_A_FIXED_BLOCK: u32 = 3;
const BITS_OF_AN_EMPTY_FIXED_BLOCK: u32 = 10;
const EMPTY_FIXED_BLOCK: u32 = 0b010;

#[derive(Clone, Copy)]
pub struct SinceTheLastBlock {
    bits_left_over: u32,
    bits_left_over_count: u32,
    bytes: [u8; BYTES_OF_A_FLUSHED_BLOCK_AND_A_LINE_END],
    taken: usize,
}

impl SinceTheLastBlock {
    pub fn ending_with(bits_left_over: u8, count: u8) -> Self {
        Self {
            bits_left_over: u32::from(bits_left_over),
            bits_left_over_count: u32::from(count),
            bytes: [0; BYTES_OF_A_FLUSHED_BLOCK_AND_A_LINE_END],
            taken: 0,
        }
    }

    pub fn take(&mut self, input: &[u8]) {
        for (kept, byte) in self.bytes.iter_mut().skip(self.taken).zip(input) {
            *kept = *byte;
        }
        self.taken = self.taken.saturating_add(input.len());
    }

    pub fn holds_no_data(self) -> bool {
        let Some(bytes) = self.bytes.get(..self.taken) else {
            return false;
        };
        LINE_ENDS
            .iter()
            .filter_map(|line_end| bytes.strip_suffix(*line_end))
            .any(|before_it| {
                self.bits_left_over == 0 && before_it.is_empty()
                    || self.is_an_empty_fixed_block_flushed_short(before_it)
            })
    }

    fn is_an_empty_fixed_block_flushed_short(self, bytes: &[u8]) -> bool {
        let (bits, count) = bytes.iter().fold(
            (self.bits_left_over, self.bits_left_over_count),
            |(bits, count), byte| {
                (
                    bits | u32::from(*byte).wrapping_shl(count),
                    count.saturating_add(u8::BITS),
                )
            },
        );
        bits == EMPTY_FIXED_BLOCK
            && (BITS_OPENING_A_FIXED_BLOCK..BITS_OF_AN_EMPTY_FIXED_BLOCK).contains(&count)
    }
}
