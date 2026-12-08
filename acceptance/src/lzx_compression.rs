use crate::prefix_code_lengths::{canonical_codes, code_lengths};
use crate::repeated_strings::{Token, tokens};

pub const FRAME_BYTES: usize = 32 * 1024;
const LITERALS: usize = 256;
const LENGTH_HEADERS: usize = 8;
const LENGTH_SYMBOLS: usize = 249;
const PRETREE_SYMBOLS: usize = 20;
const PRETREE_LENGTH_BITS: u32 = 4;
const PRETREE_LONGEST: u32 = 15;
const MAIN_LONGEST: u32 = 16;
const ALIGNED_SYMBOLS: usize = 8;
const ALIGNED_LENGTH_BITS: u32 = 3;
const ALIGNED_LENGTH: u32 = 3;
const DELTA_MODULUS: u32 = 17;
const VERBATIM_BLOCK: u64 = 1;
const ALIGNED_BLOCK: u64 = 2;
const UNCOMPRESSED_BLOCK: u64 = 3;
const SHORTEST_MATCH: usize = 2;
const LONGEST_MATCH: usize = SHORTEST_MATCH + LENGTH_HEADERS - 1 + LENGTH_SYMBOLS - 1;
const FARTHEST_OFFSET_BELOW_THE_WINDOW: usize = 3;
const FIRST_NEW_OFFSET_SLOT: usize = 3;
const LARGEST_SLOT: usize = 50;
const LARGEST_EXTRA_BITS: u32 = 17;
const REPEATED_OFFSETS_AT_START: u32 = 1;
const SHORTEST_ENCODED_MATCH: usize = 3;
const SMALLEST_WINDOW_BITS: u32 = 15;
const POSITION_SLOTS_FROM_THE_SMALLEST_WINDOW: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzxBlocks {
    Verbatim,
    Aligned,
    Uncompressed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzxSettings {
    pub window_bits: u32,
    pub blocks: LzxBlocks,
    pub translation_size: Option<u32>,
}

#[must_use]
pub fn lzx_frames(contents: &[u8], settings: LzxSettings) -> Vec<Vec<u8>> {
    let mut encoder = Encoder {
        out: SixteenBitWords::default(),
        previous_main: vec![0; main_symbols(settings.window_bits)],
        previous_length: vec![0; LENGTH_SYMBOLS],
        settings,
    };
    match settings.translation_size {
        Some(size) => {
            encoder.out.bits(1, 1);
            encoder.out.bits(u64::from(size >> 16), 16);
            encoder.out.bits(u64::from(size & 0xffff), 16);
        }
        None => encoder.out.bits(0, 1),
    }
    let mut frames = Vec::new();
    for (index, frame) in contents.chunks(FRAME_BYTES).enumerate() {
        let start = index.wrapping_mul(FRAME_BYTES);
        encoder.block(contents, start, frame.len());
        encoder.out.align();
        frames.push(std::mem::take(&mut encoder.out.bytes));
    }
    frames
}

#[must_use]
pub fn position_slots(window_bits: u32) -> usize {
    POSITION_SLOTS_FROM_THE_SMALLEST_WINDOW
        .get(usize::try_from(window_bits.saturating_sub(SMALLEST_WINDOW_BITS)).unwrap_or(0))
        .copied()
        .unwrap_or(0)
}

#[must_use]
pub fn main_symbols(window_bits: u32) -> usize {
    LITERALS.wrapping_add(position_slots(window_bits).wrapping_mul(LENGTH_HEADERS))
}

fn extra_bits(slot: usize) -> u32 {
    u32::try_from(slot.saturating_sub(2) / 2)
        .unwrap_or(LARGEST_EXTRA_BITS)
        .min(LARGEST_EXTRA_BITS)
}

fn position_base(slot: usize) -> usize {
    (0..slot).fold(0usize, |base, earlier| {
        base.wrapping_add(1usize.wrapping_shl(extra_bits(earlier)))
    })
}

#[derive(Default)]
struct SixteenBitWords {
    bytes: Vec<u8>,
    held: u32,
    held_count: u32,
}

impl SixteenBitWords {
    fn bits(&mut self, value: u64, count: u32) {
        for bit in (0..count).rev() {
            self.held = self.held.wrapping_shl(1) | u32::from(value.wrapping_shr(bit) & 1 == 1);
            self.held_count = self.held_count.wrapping_add(1);
            if self.held_count == 16 {
                self.bytes.extend_from_slice(
                    &u16::try_from(self.held & 0xffff).unwrap_or(0).to_le_bytes(),
                );
                self.held = 0;
                self.held_count = 0;
            }
        }
    }

    fn align(&mut self) {
        if self.held_count > 0 {
            self.bits(0, 16u32.wrapping_sub(self.held_count));
        }
    }

    fn pad_to_the_next_word(&mut self) {
        self.bits(0, 16u32.wrapping_sub(self.held_count));
    }
}

struct Encoder {
    out: SixteenBitWords,
    previous_main: Vec<u32>,
    previous_length: Vec<u32>,
    settings: LzxSettings,
}

impl Encoder {
    fn block(&mut self, contents: &[u8], start: usize, length: usize) {
        let kind = match self.settings.blocks {
            LzxBlocks::Verbatim => VERBATIM_BLOCK,
            LzxBlocks::Aligned => ALIGNED_BLOCK,
            LzxBlocks::Uncompressed => UNCOMPRESSED_BLOCK,
        };
        self.out.bits(kind, 3);
        let size = u64::try_from(length).unwrap_or(0);
        self.out.bits(size >> 8, 16);
        self.out.bits(size & 0xff, 8);
        let frame = contents
            .get(start..start.wrapping_add(length))
            .unwrap_or_default();
        if kind == UNCOMPRESSED_BLOCK {
            self.out.pad_to_the_next_word();
            for _ in 0..3 {
                self.out
                    .bytes
                    .extend_from_slice(&REPEATED_OFFSETS_AT_START.to_le_bytes());
            }
            self.out.bytes.extend_from_slice(frame);
            if length % 2 == 1 {
                self.out.bytes.push(0);
            }
            return;
        }
        let farthest = 1usize
            .wrapping_shl(self.settings.window_bits)
            .wrapping_sub(FARTHEST_OFFSET_BELOW_THE_WINDOW);
        let tokens = tokens(
            contents,
            start..start.wrapping_add(length),
            farthest,
            SHORTEST_ENCODED_MATCH,
            LONGEST_MATCH,
        );
        let mut main = Vec::new();
        let mut lengths = Vec::new();
        for token in &tokens {
            match token {
                Token::Literal(byte) => main.push(u16::from(*byte)),
                Token::Match { length, offset } => {
                    let (symbol, footer) = match_symbols(*length, *offset);
                    main.push(symbol);
                    if let Some(footer) = footer {
                        lengths.push(footer);
                    }
                }
            }
        }
        let main_lengths = code_lengths(&main, self.previous_main.len(), MAIN_LONGEST);
        let length_lengths = code_lengths(&lengths, LENGTH_SYMBOLS, MAIN_LONGEST);
        let aligned = kind == ALIGNED_BLOCK;
        if aligned {
            for _ in 0..ALIGNED_SYMBOLS {
                self.out
                    .bits(u64::from(ALIGNED_LENGTH), ALIGNED_LENGTH_BITS);
            }
        }
        let previous_main = std::mem::take(&mut self.previous_main);
        self.tree_lengths(
            previous_main.get(..LITERALS).unwrap_or_default(),
            main_lengths.get(..LITERALS).unwrap_or_default(),
        );
        self.tree_lengths(
            previous_main.get(LITERALS..).unwrap_or_default(),
            main_lengths.get(LITERALS..).unwrap_or_default(),
        );
        let previous_length = std::mem::take(&mut self.previous_length);
        self.tree_lengths(&previous_length, &length_lengths);
        let main_codes = canonical_codes(&main_lengths, MAIN_LONGEST);
        let length_codes = canonical_codes(&length_lengths, MAIN_LONGEST);
        for token in &tokens {
            match token {
                Token::Literal(byte) => self.code(&main_codes, usize::from(*byte)),
                Token::Match { length, offset } => {
                    let (symbol, footer) = match_symbols(*length, *offset);
                    self.code(&main_codes, usize::from(symbol));
                    if let Some(footer) = footer {
                        self.code(&length_codes, usize::from(footer));
                    }
                    self.offset_bits(*offset, aligned);
                }
            }
        }
        self.previous_main = main_lengths;
        self.previous_length = length_lengths;
    }

    fn code(&mut self, codes: &[(u64, u32)], symbol: usize) {
        let (code, length) = codes.get(symbol).copied().unwrap_or((0, 0));
        self.out.bits(code, length);
    }

    fn tree_lengths(&mut self, previous: &[u32], wanted: &[u32]) {
        let deltas: Vec<u16> = previous
            .iter()
            .zip(wanted)
            .map(|(old, new)| {
                u16::try_from(old.wrapping_add(DELTA_MODULUS).wrapping_sub(*new) % DELTA_MODULUS)
                    .unwrap_or(0)
            })
            .collect();
        let pretree = code_lengths(&deltas, PRETREE_SYMBOLS, PRETREE_LONGEST);
        for length in &pretree {
            self.out.bits(u64::from(*length), PRETREE_LENGTH_BITS);
        }
        let codes = canonical_codes(&pretree, PRETREE_LONGEST);
        for delta in deltas {
            self.code(&codes, usize::from(delta));
        }
    }

    fn offset_bits(&mut self, offset: usize, aligned: bool) {
        let formatted = offset.wrapping_add(2);
        let slot = slot_of(formatted);
        let extra = extra_bits(slot);
        let value = u64::try_from(formatted.wrapping_sub(position_base(slot))).unwrap_or(0);
        if aligned && extra >= ALIGNED_LENGTH {
            self.out
                .bits(value >> ALIGNED_LENGTH, extra.wrapping_sub(ALIGNED_LENGTH));
            self.out.bits(value & 7, ALIGNED_LENGTH);
        } else {
            self.out.bits(value, extra);
        }
    }
}

fn slot_of(formatted: usize) -> usize {
    (FIRST_NEW_OFFSET_SLOT..LARGEST_SLOT)
        .find(|slot| position_base(slot.wrapping_add(1)) > formatted)
        .unwrap_or(FIRST_NEW_OFFSET_SLOT)
}

fn match_symbols(length: usize, offset: usize) -> (u16, Option<u16>) {
    let slot = slot_of(offset.wrapping_add(2));
    let over = length.wrapping_sub(SHORTEST_MATCH);
    let header = over.min(LENGTH_HEADERS - 1);
    let symbol = LITERALS
        .wrapping_add(slot.wrapping_mul(LENGTH_HEADERS))
        .wrapping_add(header);
    let footer = (header == LENGTH_HEADERS - 1)
        .then(|| u16::try_from(over.wrapping_sub(LENGTH_HEADERS - 1)).unwrap_or(0));
    (u16::try_from(symbol).unwrap_or(0), footer)
}
