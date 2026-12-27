use acceptance::lzx_compression::{FRAME_BYTES, LzxBlock, LzxCodes, LzxToken, lzx_of_frames};

use crate::lzx_steps::{Failing, Step};

const SHORTEST_MATCH: usize = 2;
const LONGEST_MATCH: usize = 257;
const BELOW_THE_WINDOW: usize = 3;
const NEARBY: usize = 16;
const MOST_BLOCKS_BEFORE_THE_REST_IS_STORED: usize = 4096;
const BYTES_LOST_AT_THE_END: usize = 6;
const NO_CODE_AND_NO_BLOCK: [u8; 64] = [0xff; 64];
const CALL: u8 = 0xe8;
const BYTES_OF_A_CALL: usize = 5;
const ALIKE: u8 = b'z';

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interval {
    pub frames: Vec<Vec<u8>>,
    pub needs_the_input_to_end: bool,
}

impl Interval {
    #[must_use]
    pub fn following(steps: &[u8], window_bits: u32, frames: usize) -> Option<Self> {
        let steps: Vec<Step> = steps.iter().copied().map(Step::from_byte).collect();
        let mut writer = Writer::of(window_bits, frames);
        while !writer.ended() {
            let before = writer.progress();
            let mut last = None;
            for step in &steps {
                writer.follow(*step, &mut last);
            }
            if writer.progress() == before {
                break;
            }
        }
        writer.finished()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Whole,
    CutShort(Failing),
}

struct Writer {
    window_bits: u32,
    frames_wanted: usize,
    frames: Vec<Vec<LzxBlock>>,
    blocks: Vec<LzxBlock>,
    blocks_in_all: usize,
    tokens: Vec<LzxToken>,
    in_the_block: usize,
    in_the_frame: usize,
    reachable: usize,
    aligned: bool,
    codes: LzxCodes,
    without_a_pattern: u32,
    digits_written: usize,
    shared_offset: usize,
    matches: usize,
    translation_size: Option<u32>,
    ending: Ending,
}

impl Writer {
    fn of(window_bits: u32, frames_wanted: usize) -> Self {
        Self {
            window_bits,
            frames_wanted,
            frames: Vec::new(),
            blocks: Vec::new(),
            blocks_in_all: 0,
            tokens: Vec::new(),
            in_the_block: 0,
            in_the_frame: 0,
            reachable: 0,
            aligned: false,
            codes: LzxCodes::ByHowOftenTheyAreUsed,
            without_a_pattern: 1,
            digits_written: 0,
            shared_offset: 1,
            matches: 0,
            translation_size: None,
            ending: Ending::Whole,
        }
    }

    const fn progress(&self) -> (usize, usize) {
        (self.reachable, self.blocks_in_all)
    }

    const fn ended(&self) -> bool {
        self.is_cut_short()
            || self.frames.len() >= self.frames_wanted
            || self.blocks_in_all >= MOST_BLOCKS_BEFORE_THE_REST_IS_STORED
    }

    const fn is_cut_short(&self) -> bool {
        matches!(
            self.ending,
            Ending::CutShort(
                Failing::AtABlockOfNoKind
                    | Failing::WithinItsCodes
                    | Failing::InAStoredBlockTheInputEndsIn
            )
        )
    }

    fn follow(&mut self, step: Step, last: &mut Option<Step>) {
        if self.ended() {
            return;
        }
        if let Step::TheStepBefore { times } = step {
            if let Some(before) = *last {
                for _ in 0..times {
                    self.follow(before, &mut None);
                }
            }
            return;
        }
        *last = Some(step);
        match step {
            Step::BytesWithoutAPattern { count } => {
                self.literals(count, Self::any_byte);
            }
            Step::BytesAlike { count } => self.literals(count, |_| ALIKE),
            Step::Digits { count } => self.literals(count, Self::next_digit),
            Step::Calls { count } => {
                for _ in 0..count {
                    if self.ended() || self.left_in_the_frame() < BYTES_OF_A_CALL {
                        break;
                    }
                    let [low, high] = [self.any_byte(), self.any_byte()];
                    for byte in [CALL, low, high, 0, 0] {
                        self.token(LzxToken::Literal(byte), 1);
                    }
                }
            }
            Step::MatchAnywhere { length } => {
                let offset = self.any_offset();
                self.a_match(length, offset);
            }
            Step::MatchNearby { length } => {
                let offset = usize::from(self.any_byte()) % NEARBY;
                self.a_match(length, offset.saturating_add(1));
            }
            Step::MatchAsFarBackAsCanBe { length } => self.a_match(length, usize::MAX),
            Step::MatchAtAnOffsetUsedBefore { length, which } => {
                self.matched(length, |length| LzxToken::MatchAtAnOffsetUsedBefore {
                    length,
                    which,
                });
            }
            Step::MatchOfAnyLength { offsets_shared_by } => {
                if self.matches.is_multiple_of(offsets_shared_by) {
                    self.shared_offset = self.any_offset();
                }
                let length = SHORTEST_MATCH.saturating_add(usize::from(self.any_byte()));
                self.a_match(length, self.shared_offset);
            }
            Step::NewBlock { aligned, codes } => {
                self.end_the_block();
                self.aligned = aligned;
                self.codes = codes;
            }
            Step::StoredBlock { length } => self.stored(length),
            Step::CodedBlockOfNothing { aligned } => {
                self.end_the_block();
                self.block(LzxBlock::Coded {
                    tokens: Vec::new(),
                    length: 0,
                    aligned,
                    codes: self.codes,
                });
            }
            Step::CallsAreTranslated { up_to } => self.translation_size = Some(up_to),
            Step::Fail(failing) => {
                self.ending = Ending::CutShort(failing);
                if failing == Failing::WithinItsCodes {
                    let held = self.in_the_block.saturating_add(self.left_in_the_frame());
                    self.end_the_block_as_if_it_held(held);
                }
            }
            Step::TheStepBefore { .. } => {}
        }
    }

    fn any_byte(&mut self) -> u8 {
        self.without_a_pattern = self
            .without_a_pattern
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        self.without_a_pattern.to_be_bytes()[0]
    }

    fn any_offset(&mut self) -> usize {
        let [high, middle, low] = [self.any_byte(), self.any_byte(), self.any_byte()];
        let number = u32::from_be_bytes([0, high, middle, low]);
        let farthest = self.farthest_offset().max(1);
        usize::try_from(number)
            .unwrap_or(0)
            .checked_rem(farthest)
            .unwrap_or(0)
            .saturating_add(1)
    }

    fn next_digit(&mut self) -> u8 {
        self.digits_written = self.digits_written.saturating_add(1);
        let number = self.digits_written >> 2;
        let place = u32::try_from(self.digits_written & 3).unwrap_or(0);
        if place == 0 {
            return b' ';
        }
        let digit = number
            .checked_div(10usize.saturating_pow(place.saturating_sub(1)))
            .and_then(|digits| digits.checked_rem(10))
            .and_then(|digit| u8::try_from(digit).ok())
            .unwrap_or(0);
        b'0'.saturating_add(digit)
    }

    const fn left_in_the_frame(&self) -> usize {
        FRAME_BYTES.saturating_sub(self.in_the_frame)
    }

    fn farthest_offset(&self) -> usize {
        1usize
            .wrapping_shl(self.window_bits)
            .saturating_sub(BELOW_THE_WINDOW)
            .min(self.reachable)
    }

    fn literals(&mut self, count: usize, byte: fn(&mut Self) -> u8) {
        for _ in 0..count {
            if self.ended() {
                return;
            }
            let literal = LzxToken::Literal(byte(self));
            self.token(literal, 1);
        }
    }

    fn a_match(&mut self, length: usize, offset: usize) {
        let offset = offset.min(self.farthest_offset());
        self.matched(length, |length| LzxToken::Match { length, offset });
    }

    fn matched(&mut self, length: usize, token: impl Fn(usize) -> LzxToken) {
        let length = length.min(LONGEST_MATCH).min(self.left_in_the_frame());
        if length < SHORTEST_MATCH || self.reachable == 0 {
            let literal = LzxToken::Literal(self.any_byte());
            self.token(literal, 1);
        } else {
            self.matches = self.matches.saturating_add(1);
            self.token(token(length), length);
        }
    }

    fn token(&mut self, token: LzxToken, length: usize) {
        self.tokens.push(token);
        self.in_the_block = self.in_the_block.saturating_add(length);
        self.written(length);
    }

    fn written(&mut self, length: usize) {
        self.reachable = self.reachable.saturating_add(length);
        self.in_the_frame = self.in_the_frame.saturating_add(length);
        if self.left_in_the_frame() == 0 {
            self.end_the_block();
            self.frames.push(std::mem::take(&mut self.blocks));
            self.in_the_frame = 0;
        }
    }

    fn stored(&mut self, length: usize) {
        self.end_the_block();
        let length = length.min(self.left_in_the_frame());
        let bytes = (0..length).map(|_| self.any_byte()).collect();
        self.block(LzxBlock::Copied(bytes));
        self.written(length);
    }

    fn end_the_block(&mut self) {
        if !self.tokens.is_empty() {
            self.end_the_block_as_if_it_held(self.in_the_block);
        }
    }

    fn end_the_block_as_if_it_held(&mut self, length: usize) {
        let block = LzxBlock::Coded {
            tokens: std::mem::take(&mut self.tokens),
            length,
            aligned: self.aligned,
            codes: self.codes,
        };
        self.in_the_block = 0;
        self.block(block);
    }

    fn block(&mut self, block: LzxBlock) {
        self.blocks.push(block);
        self.blocks_in_all = self.blocks_in_all.saturating_add(1);
    }

    fn finished(mut self) -> Option<Interval> {
        let left_out = match self.ending {
            Ending::CutShort(Failing::InAStoredBlockTheInputEndsIn) => {
                let left = self.left_in_the_frame();
                self.stored(left);
                left
            }
            Ending::CutShort(Failing::AtABlockOfNoKind) => {
                self.end_the_block();
                0
            }
            Ending::CutShort(Failing::WithinItsCodes) => 0,
            Ending::Whole | Ending::CutShort(Failing::AtTheEndOfTheInterval) => {
                while self.frames.len() < self.frames_wanted {
                    self.stored(self.left_in_the_frame());
                }
                0
            }
        };
        if !self.blocks.is_empty() {
            self.frames.push(self.blocks);
        }
        let blocks: Vec<&[LzxBlock]> = self.frames.iter().map(Vec::as_slice).collect();
        let mut frames = lzx_of_frames(self.window_bits, self.translation_size, &blocks)?;
        if frames.is_empty() {
            frames.push(Vec::new());
        }
        let last = frames.last_mut()?;
        match self.ending {
            Ending::Whole => {}
            Ending::CutShort(Failing::InAStoredBlockTheInputEndsIn) => {
                let kept = last.len().saturating_sub(left_out.next_multiple_of(2));
                last.truncate(kept);
            }
            Ending::CutShort(Failing::AtTheEndOfTheInterval) => {
                last.truncate(last.len().saturating_sub(BYTES_LOST_AT_THE_END));
                last.extend(NO_CODE_AND_NO_BLOCK);
            }
            Ending::CutShort(Failing::AtABlockOfNoKind | Failing::WithinItsCodes) => {
                last.extend(NO_CODE_AND_NO_BLOCK);
            }
        }
        Some(Interval {
            frames,
            needs_the_input_to_end: self.ending
                == Ending::CutShort(Failing::InAStoredBlockTheInputEndsIn),
        })
    }
}
