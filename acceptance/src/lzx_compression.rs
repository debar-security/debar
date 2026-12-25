use std::sync::LazyLock;

use crate::prefix_code_lengths::{canonical_codes, code_lengths, huffman_lengths};
use crate::repeated_strings::Matcher;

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
const REPEATED_OFFSETS: usize = 3;
const ALIGNED_LONGEST: u32 = 7;
const ZEROS_SHORT: u16 = 17;
const ZEROS_LONG: u16 = 18;
const SAME_RUN: u16 = 19;
const ZEROS_SHORT_RUNS: std::ops::RangeInclusive<usize> = 4..=19;
const ZEROS_LONG_RUNS: std::ops::RangeInclusive<usize> = 20..=51;
const SAME_RUNS: std::ops::RangeInclusive<usize> = 4..=5;
const ZEROS_SHORT_BITS: u32 = 4;
const ZEROS_LONG_BITS: u32 = 5;
const SAME_RUN_BITS: u32 = 1;
const SHORTEST_ENCODED_MATCH: usize = 3;
const SMALLEST_WINDOW_BITS: u32 = 15;
const LARGEST_BLOCK_BYTES: usize = 0xff_ffff;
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LzxCodingUsed {
    pub repeated_offset_slots: [usize; REPEATED_OFFSETS],
    pub zero_runs_up_to_19: usize,
    pub zero_runs_up_to_51: usize,
    pub runs_of_one_length: usize,
    pub uneven_aligned_trees: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzxCoded {
    pub frames: Vec<Vec<u8>>,
    pub used: LzxCodingUsed,
}

#[must_use]
pub fn lzx_frames(contents: &[u8], settings: LzxSettings) -> Option<Vec<Vec<u8>>> {
    Some(lzx_coded(contents, settings)?.frames)
}

#[must_use]
pub fn lzx_copying_from_a_loaded_offset(
    window_bits: u32,
    raw: &[u8],
    offset: u32,
    copied: usize,
) -> Option<Vec<u8>> {
    if (raw.len() % FRAME_BYTES).checked_add(copied)? > FRAME_BYTES
        || !(SHORTEST_MATCH..=LONGEST_MATCH).contains(&copied)
        || raw.len() > LARGEST_BLOCK_BYTES
    {
        return None;
    }
    let mut encoder = Encoder::new(LzxSettings {
        window_bits,
        blocks: LzxBlocks::Verbatim,
        translation_size: None,
    });
    encoder.out.bits(0, 1);
    encoder.header(UNCOMPRESSED_BLOCK, raw.len());
    encoder.uncompressed(raw, [offset, 1, 1]);
    encoder.header(VERBATIM_BLOCK, copied);
    encoder.tokens_block(
        &[Coded::Match {
            length: copied,
            offset: 0,
            slot: 0,
        }],
        false,
    )?;
    encoder.out.align();
    Some(encoder.out.bytes)
}

#[derive(Debug, Clone)]
pub enum LzxToken {
    Literal(u8),
    Match { length: usize, offset: usize },
    MatchAtAnOffsetUsedBefore { length: usize, which: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzxCodes {
    ByHowOftenTheyAreUsed,
    AsLongAsTheyCanBe,
    AsLongAsTheyCanBeForLengthsToo,
}

#[derive(Debug, Clone)]
pub enum LzxBlock {
    Copied(Vec<u8>),
    Coded {
        tokens: Vec<LzxToken>,
        length: usize,
        aligned: bool,
        codes: LzxCodes,
    },
}

#[must_use]
pub fn lzx_of_blocks(window_bits: u32, blocks: &[LzxBlock]) -> Option<Vec<u8>> {
    lzx_of_frames(window_bits, None, &[blocks]).map(|frames| frames.concat())
}

#[must_use]
pub fn lzx_of_frames(
    window_bits: u32,
    translation_size: Option<u32>,
    frames: &[&[LzxBlock]],
) -> Option<Vec<Vec<u8>>> {
    let mut encoder = Encoder::new(LzxSettings {
        window_bits,
        blocks: LzxBlocks::Verbatim,
        translation_size,
    });
    encoder.translation_header();
    frames
        .iter()
        .map(|blocks| {
            for block in *blocks {
                encoder.given_block(block)?;
            }
            encoder.out.align();
            Some(std::mem::take(&mut encoder.out.bytes))
        })
        .collect()
}

fn as_given(token: &LzxToken) -> Coded {
    match token {
        LzxToken::Literal(byte) => Coded::Literal(*byte),
        LzxToken::Match { length, offset } => Coded::Match {
            length: *length,
            offset: *offset,
            slot: slot_of(offset.wrapping_add(2)),
        },
        LzxToken::MatchAtAnOffsetUsedBefore { length, which } => Coded::Match {
            length: *length,
            offset: 0,
            slot: (*which).min(REPEATED_OFFSETS - 1),
        },
    }
}

fn as_long_as_they_can_be(lengths: &[u32]) -> Vec<u32> {
    let used = u64::try_from(lengths.iter().filter(|length| **length > 0).count()).unwrap_or(0);
    let room = 1u64.wrapping_shl(MAIN_LONGEST).saturating_sub(used);
    let mut fills_the_room = (1..=MAIN_LONGEST)
        .filter(|length| room.wrapping_shr(MAIN_LONGEST.wrapping_sub(*length)) & 1 == 1);
    lengths
        .iter()
        .map(|length| {
            if *length > 0 {
                MAIN_LONGEST
            } else {
                fills_the_room.next().unwrap_or(0)
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzxPiece {
    Main(u16),
    Length(u16),
    Bits { value: u64, count: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzxCodeLengths {
    pub main: Vec<u32>,
    pub length: Vec<u32>,
}

#[must_use]
pub fn lzx_frames_of_pieces(
    settings: LzxSettings,
    lengths: &LzxCodeLengths,
    frames: &[Vec<LzxPiece>],
) -> Option<Vec<Vec<u8>>> {
    let mut encoder = Encoder::new(settings);
    encoder.translation_header();
    let aligned = settings.blocks == LzxBlocks::Aligned;
    let kind = if aligned {
        ALIGNED_BLOCK
    } else {
        VERBATIM_BLOCK
    };
    encoder.header(kind, frames.len().checked_mul(FRAME_BYTES)?);
    if aligned {
        for _ in 0..ALIGNED_SYMBOLS {
            encoder
                .out
                .bits(u64::from(ALIGNED_LENGTH), ALIGNED_LENGTH_BITS);
        }
    }
    encoder.trees(&lengths.main, &lengths.length)?;
    let main_codes = canonical_codes(&lengths.main, MAIN_LONGEST);
    let length_codes = canonical_codes(&lengths.length, MAIN_LONGEST);
    let mut written = Vec::new();
    for frame in frames {
        for piece in frame {
            match *piece {
                LzxPiece::Main(symbol) => encoder.code(&main_codes, usize::from(symbol))?,
                LzxPiece::Length(symbol) => encoder.code(&length_codes, usize::from(symbol))?,
                LzxPiece::Bits { value, count } => encoder.out.bits(value, count),
            }
        }
        encoder.out.align();
        written.push(std::mem::take(&mut encoder.out.bytes));
    }
    Some(written)
}

#[must_use]
pub fn lzx_coded(contents: &[u8], settings: LzxSettings) -> Option<LzxCoded> {
    let mut encoder = Encoder::new(settings);
    encoder.translation_header();
    let mut frames = Vec::new();
    for (index, frame) in contents.chunks(FRAME_BYTES).enumerate() {
        let start = index.wrapping_mul(FRAME_BYTES);
        encoder.block(contents, start, frame.len())?;
        encoder.out.align();
        frames.push(std::mem::take(&mut encoder.out.bytes));
    }
    Some(LzxCoded {
        frames,
        used: encoder.used,
    })
}

#[must_use]
pub fn lzx_frame_in_blocks_of(
    contents: &[u8],
    settings: LzxSettings,
    block_bytes: usize,
) -> Option<Vec<u8>> {
    if contents.len() > FRAME_BYTES || block_bytes == 0 {
        return None;
    }
    let mut encoder = Encoder::new(settings);
    encoder.out.bits(0, 1);
    for start in (0..contents.len()).step_by(block_bytes) {
        let length = block_bytes.min(contents.len().wrapping_sub(start));
        encoder.block(contents, start, length)?;
    }
    encoder.out.align();
    Some(encoder.out.bytes)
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

static POSITION_BASES: LazyLock<Vec<usize>> = LazyLock::new(|| {
    (0..=LARGEST_SLOT)
        .scan(0usize, |next, slot| {
            let base = *next;
            *next = base.wrapping_add(1usize.wrapping_shl(extra_bits(slot)));
            Some(base)
        })
        .collect()
});

fn position_base(slot: usize) -> usize {
    POSITION_BASES.get(slot).copied().unwrap_or(0)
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

enum Coded {
    Literal(u8),
    Match {
        length: usize,
        offset: usize,
        slot: usize,
    },
}

struct TreeSymbol {
    symbol: u16,
    extra: Option<(u64, u32)>,
    inner: Option<u16>,
}

struct Encoder {
    out: SixteenBitWords,
    previous_main: Vec<u32>,
    previous_length: Vec<u32>,
    repeated: [usize; REPEATED_OFFSETS],
    used: LzxCodingUsed,
    settings: LzxSettings,
    codes: LzxCodes,
}

impl Encoder {
    fn new(settings: LzxSettings) -> Self {
        Self {
            out: SixteenBitWords::default(),
            previous_main: vec![0; main_symbols(settings.window_bits)],
            previous_length: vec![0; LENGTH_SYMBOLS],
            repeated: [1; REPEATED_OFFSETS],
            used: LzxCodingUsed::default(),
            settings,
            codes: LzxCodes::ByHowOftenTheyAreUsed,
        }
    }

    fn translation_header(&mut self) {
        match self.settings.translation_size {
            Some(size) => {
                self.out.bits(1, 1);
                self.out.bits(u64::from(size >> 16), 16);
                self.out.bits(u64::from(size & 0xffff), 16);
            }
            None => self.out.bits(0, 1),
        }
    }

    fn trees(&mut self, main: &[u32], length: &[u32]) -> Option<()> {
        let previous_main = std::mem::take(&mut self.previous_main);
        self.tree_lengths(previous_main.get(..LITERALS)?, main.get(..LITERALS)?)?;
        self.tree_lengths(previous_main.get(LITERALS..)?, main.get(LITERALS..)?)?;
        let previous_length = std::mem::take(&mut self.previous_length);
        self.tree_lengths(&previous_length, length)
    }

    fn given_block(&mut self, block: &LzxBlock) -> Option<()> {
        match block {
            LzxBlock::Copied(raw) => {
                self.header(UNCOMPRESSED_BLOCK, raw.len());
                self.uncompressed(raw, [REPEATED_OFFSETS_AT_START; REPEATED_OFFSETS]);
                Some(())
            }
            LzxBlock::Coded {
                tokens,
                length,
                aligned,
                codes,
            } => {
                let kind = if *aligned {
                    ALIGNED_BLOCK
                } else {
                    VERBATIM_BLOCK
                };
                self.header(kind, *length);
                self.codes = *codes;
                let tokens: Vec<Coded> = tokens.iter().map(as_given).collect();
                self.tokens_block(&tokens, *aligned)
            }
        }
    }

    fn block(&mut self, contents: &[u8], start: usize, length: usize) -> Option<()> {
        let kind = match self.settings.blocks {
            LzxBlocks::Verbatim => VERBATIM_BLOCK,
            LzxBlocks::Aligned => ALIGNED_BLOCK,
            LzxBlocks::Uncompressed => UNCOMPRESSED_BLOCK,
        };
        self.header(kind, length);
        let frame = contents.get(start..start.checked_add(length)?)?;
        if kind == UNCOMPRESSED_BLOCK {
            self.uncompressed(frame, [REPEATED_OFFSETS_AT_START; REPEATED_OFFSETS]);
            return Some(());
        }
        let tokens = self.coded(contents, start, start.wrapping_add(length));
        self.tokens_block(&tokens, kind == ALIGNED_BLOCK)
    }

    fn header(&mut self, kind: u64, length: usize) {
        self.out.bits(kind, 3);
        let size = u64::try_from(length).unwrap_or(0);
        self.out.bits(size >> 8, 16);
        self.out.bits(size & 0xff, 8);
    }

    fn uncompressed(&mut self, raw: &[u8], repeated: [u32; REPEATED_OFFSETS]) {
        self.out.pad_to_the_next_word();
        for offset in repeated {
            self.out.bytes.extend_from_slice(&offset.to_le_bytes());
        }
        self.repeated = repeated.map(|offset| usize::try_from(offset).unwrap_or(0));
        self.out.bytes.extend_from_slice(raw);
        if raw.len() % 2 == 1 {
            self.out.bytes.push(0);
        }
    }

    fn tokens_block(&mut self, tokens: &[Coded], aligned: bool) -> Option<()> {
        let mut main = Vec::new();
        let mut lengths = Vec::new();
        let mut aligned_values = Vec::new();
        for token in tokens {
            match token {
                Coded::Literal(byte) => main.push(u16::from(*byte)),
                Coded::Match {
                    length,
                    offset,
                    slot,
                } => {
                    let (symbol, footer) = match_symbols(*length, *slot);
                    main.push(symbol);
                    if let Some(footer) = footer {
                        lengths.push(footer);
                    }
                    if let Some((_, value, extra)) = new_offset_bits(*offset, *slot)
                        && extra >= ALIGNED_LENGTH
                    {
                        aligned_values.push(u16::try_from(value & 7).unwrap_or(0));
                    }
                }
            }
        }
        let main_lengths =
            sparse_code_lengths(&main, self.previous_main.len(), MAIN_LONGEST, false);
        let main_lengths = match self.codes {
            LzxCodes::ByHowOftenTheyAreUsed => main_lengths,
            LzxCodes::AsLongAsTheyCanBe | LzxCodes::AsLongAsTheyCanBeForLengthsToo => {
                as_long_as_they_can_be(&main_lengths)
            }
        };
        let length_lengths = sparse_code_lengths(&lengths, LENGTH_SYMBOLS, MAIN_LONGEST, true);
        let length_lengths =
            if self.codes == LzxCodes::AsLongAsTheyCanBeForLengthsToo && !lengths.is_empty() {
                as_long_as_they_can_be(&length_lengths)
            } else {
                length_lengths
            };
        let aligned_codes = if aligned {
            let aligned_lengths = code_lengths(&aligned_values, ALIGNED_SYMBOLS, ALIGNED_LONGEST);
            if aligned_lengths
                .iter()
                .any(|length| *length != ALIGNED_LENGTH)
            {
                self.used.uneven_aligned_trees = self.used.uneven_aligned_trees.wrapping_add(1);
            }
            for length in &aligned_lengths {
                self.out.bits(u64::from(*length), ALIGNED_LENGTH_BITS);
            }
            Some(canonical_codes(&aligned_lengths, ALIGNED_LONGEST))
        } else {
            None
        };
        self.trees(&main_lengths, &length_lengths)?;
        let main_codes = canonical_codes(&main_lengths, MAIN_LONGEST);
        let length_codes = canonical_codes(&length_lengths, MAIN_LONGEST);
        self.write_tokens(tokens, &main_codes, &length_codes, aligned_codes.as_deref())?;
        self.previous_main = main_lengths;
        self.previous_length = length_lengths;
        Some(())
    }

    fn write_tokens(
        &mut self,
        tokens: &[Coded],
        main_codes: &[(u64, u32)],
        length_codes: &[(u64, u32)],
        aligned_codes: Option<&[(u64, u32)]>,
    ) -> Option<()> {
        for token in tokens {
            match token {
                Coded::Literal(byte) => self.code(main_codes, usize::from(*byte))?,
                Coded::Match {
                    length,
                    offset,
                    slot,
                } => {
                    let (symbol, footer) = match_symbols(*length, *slot);
                    self.code(main_codes, usize::from(symbol))?;
                    if let Some(footer) = footer {
                        self.code(length_codes, usize::from(footer))?;
                    }
                    if let Some((_, value, extra)) = new_offset_bits(*offset, *slot) {
                        match aligned_codes {
                            Some(codes) if extra >= ALIGNED_LENGTH => {
                                self.out.bits(
                                    value >> ALIGNED_LENGTH,
                                    extra.wrapping_sub(ALIGNED_LENGTH),
                                );
                                self.code(codes, usize::try_from(value & 7).unwrap_or(0))?;
                            }
                            _ => self.out.bits(value, extra),
                        }
                    }
                }
            }
        }
        Some(())
    }

    fn coded(&mut self, contents: &[u8], start: usize, end: usize) -> Vec<Coded> {
        let farthest = 1usize
            .wrapping_shl(self.settings.window_bits)
            .wrapping_sub(FARTHEST_OFFSET_BELOW_THE_WINDOW);
        let mut matcher = Matcher::new(contents, start, farthest);
        let mut coded = Vec::new();
        let mut at = start;
        while at < end {
            let most = end.wrapping_sub(at).min(LONGEST_MATCH);
            let (longest, longest_offset) = matcher.longest(at, most);
            let repeat = self
                .repeated
                .iter()
                .enumerate()
                .map(|(slot, offset)| (slot, *offset, matcher.length_at(at, *offset, most)))
                .find(|(_, _, length)| {
                    *length >= SHORTEST_ENCODED_MATCH && length.wrapping_add(1) >= longest
                });
            let chosen = match repeat {
                Some((slot, offset, length)) => Some((slot, offset, length)),
                None if longest >= SHORTEST_ENCODED_MATCH => Some((
                    slot_of(longest_offset.wrapping_add(2)),
                    longest_offset,
                    longest,
                )),
                None => None,
            };
            let Some((slot, offset, length)) = chosen else {
                matcher.remember(at);
                coded.push(Coded::Literal(contents.get(at).copied().unwrap_or(0)));
                at = at.wrapping_add(1);
                continue;
            };
            let [first, second, third] = self.repeated;
            self.repeated = match slot {
                0 => [first, second, third],
                1 => [second, first, third],
                2 => [third, second, first],
                _ => [offset, first, second],
            };
            if let Some(count) = self.used.repeated_offset_slots.get_mut(slot) {
                *count = count.wrapping_add(1);
            }
            for covered in at..at.wrapping_add(length) {
                matcher.remember(covered);
            }
            coded.push(Coded::Match {
                length,
                offset,
                slot,
            });
            at = at.wrapping_add(length);
        }
        coded
    }

    fn code(&mut self, codes: &[(u64, u32)], symbol: usize) -> Option<()> {
        let (code, length) = codes.get(symbol).copied()?;
        if length == 0 {
            return None;
        }
        self.out.bits(code, length);
        Some(())
    }

    fn tree_lengths(&mut self, previous: &[u32], wanted: &[u32]) -> Option<()> {
        let symbols = self.tree_symbols(previous, wanted)?;
        let counted: Vec<u16> = symbols
            .iter()
            .flat_map(|symbol| std::iter::once(symbol.symbol).chain(symbol.inner))
            .collect();
        let pretree = code_lengths(&counted, PRETREE_SYMBOLS, PRETREE_LONGEST);
        for length in &pretree {
            self.out.bits(u64::from(*length), PRETREE_LENGTH_BITS);
        }
        let codes = canonical_codes(&pretree, PRETREE_LONGEST);
        for symbol in symbols {
            self.code(&codes, usize::from(symbol.symbol))?;
            if let Some((value, count)) = symbol.extra {
                self.out.bits(value, count);
            }
            if let Some(inner) = symbol.inner {
                self.code(&codes, usize::from(inner))?;
            }
        }
        Some(())
    }

    fn tree_symbols(&mut self, previous: &[u32], wanted: &[u32]) -> Option<Vec<TreeSymbol>> {
        let mut symbols = Vec::new();
        let mut at = 0;
        while at < wanted.len() {
            let new = wanted.get(at).copied()?;
            let old = previous.get(at).copied()?;
            let alike = wanted
                .get(at..)?
                .iter()
                .take_while(|length| **length == new)
                .count();
            let delta =
                u16::try_from(old.wrapping_add(DELTA_MODULUS).wrapping_sub(new) % DELTA_MODULUS)
                    .unwrap_or(0);
            let (symbol, taken) = if new == 0 && alike >= *ZEROS_LONG_RUNS.start() {
                let run = alike.min(*ZEROS_LONG_RUNS.end());
                self.used.zero_runs_up_to_51 = self.used.zero_runs_up_to_51.wrapping_add(1);
                (
                    TreeSymbol {
                        symbol: ZEROS_LONG,
                        extra: Some((
                            u64::try_from(run.wrapping_sub(*ZEROS_LONG_RUNS.start())).unwrap_or(0),
                            ZEROS_LONG_BITS,
                        )),
                        inner: None,
                    },
                    run,
                )
            } else if new == 0 && alike >= *ZEROS_SHORT_RUNS.start() {
                let run = alike.min(*ZEROS_SHORT_RUNS.end());
                self.used.zero_runs_up_to_19 = self.used.zero_runs_up_to_19.wrapping_add(1);
                (
                    TreeSymbol {
                        symbol: ZEROS_SHORT,
                        extra: Some((
                            u64::try_from(run.wrapping_sub(*ZEROS_SHORT_RUNS.start())).unwrap_or(0),
                            ZEROS_SHORT_BITS,
                        )),
                        inner: None,
                    },
                    run,
                )
            } else if new != 0 && alike >= *SAME_RUNS.start() {
                let run = alike.min(*SAME_RUNS.end());
                self.used.runs_of_one_length = self.used.runs_of_one_length.wrapping_add(1);
                (
                    TreeSymbol {
                        symbol: SAME_RUN,
                        extra: Some((
                            u64::try_from(run.wrapping_sub(*SAME_RUNS.start())).unwrap_or(0),
                            SAME_RUN_BITS,
                        )),
                        inner: Some(delta),
                    },
                    run,
                )
            } else {
                (
                    TreeSymbol {
                        symbol: delta,
                        extra: None,
                        inner: None,
                    },
                    1,
                )
            };
            symbols.push(symbol);
            at = at.wrapping_add(taken);
        }
        Some(symbols)
    }
}

fn new_offset_bits(offset: usize, slot: usize) -> Option<(usize, u64, u32)> {
    if slot < FIRST_NEW_OFFSET_SLOT {
        return None;
    }
    let formatted = offset.wrapping_add(2);
    let extra = extra_bits(slot);
    let value = u64::try_from(formatted.wrapping_sub(position_base(slot))).unwrap_or(0);
    Some((slot, value, extra))
}

fn slot_of(formatted: usize) -> usize {
    let slot = POSITION_BASES
        .partition_point(|base| *base <= formatted)
        .saturating_sub(1);
    if (FIRST_NEW_OFFSET_SLOT..LARGEST_SLOT).contains(&slot) {
        slot
    } else {
        FIRST_NEW_OFFSET_SLOT
    }
}

fn match_symbols(length: usize, slot: usize) -> (u16, Option<u16>) {
    let over = length.wrapping_sub(SHORTEST_MATCH);
    let header = over.min(LENGTH_HEADERS - 1);
    let symbol = LITERALS
        .wrapping_add(slot.wrapping_mul(LENGTH_HEADERS))
        .wrapping_add(header);
    let footer = (header == LENGTH_HEADERS - 1)
        .then(|| u16::try_from(over.wrapping_sub(LENGTH_HEADERS - 1)).unwrap_or(0));
    (u16::try_from(symbol).unwrap_or(0), footer)
}

fn sparse_code_lengths(
    symbols: &[u16],
    alphabet: usize,
    longest: u32,
    empty_allowed: bool,
) -> Vec<u32> {
    let mut frequencies = vec![0u64; alphabet];
    for symbol in symbols {
        if let Some(frequency) = frequencies.get_mut(usize::from(*symbol)) {
            *frequency = frequency.wrapping_add(1);
        }
    }
    let used = frequencies
        .iter()
        .filter(|frequency| **frequency > 0)
        .count();
    if used == 0 && empty_allowed {
        return vec![0; alphabet];
    }
    for frequency in frequencies.iter_mut().take(2) {
        if used < 2 && *frequency == 0 {
            *frequency = 1;
        }
    }
    loop {
        let lengths = used_huffman_lengths(&frequencies);
        if lengths.iter().all(|length| *length <= longest) {
            return lengths;
        }
        for frequency in &mut frequencies {
            if *frequency > 0 {
                *frequency = (*frequency / 2).wrapping_add(1);
            }
        }
    }
}

fn used_huffman_lengths(frequencies: &[u64]) -> Vec<u32> {
    let used: Vec<usize> = (0..frequencies.len())
        .filter(|symbol| {
            frequencies
                .get(*symbol)
                .is_some_and(|frequency| *frequency > 0)
        })
        .collect();
    let used_frequencies: Vec<u64> = used
        .iter()
        .map(|symbol| frequencies.get(*symbol).copied().unwrap_or(0))
        .collect();
    let mut lengths = vec![0u32; frequencies.len()];
    for (symbol, length) in used.iter().zip(huffman_lengths(&used_frequencies)) {
        if let Some(slot) = lengths.get_mut(*symbol) {
            *slot = length;
        }
    }
    lengths
}
