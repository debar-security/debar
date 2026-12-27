use std::collections::VecDeque;

use debar_matching::DecodingWork;

use crate::held_bytes::bytes_held_by;

pub const CHECKPOINT_SPACING: usize = 1024;
pub const X86_BRANCH_BYTES: usize = 5;
const THUMB_BRANCH_BYTES: usize = 4;
const THUMB_HALFWORD_BYTES: usize = 2;
const X86_CALL: u8 = 0xE8;
const X86_JUMP: u8 = 0xE9;
const X86_POSITION_AHEAD: u32 = 5;
const THUMB_POSITION_AHEAD: u32 = 4;
const X86_MASK_ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
const X86_MASK_BYTE: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
const X86_MASK_BITS: u8 = 0x07;
const X86_FARTHEST_MASKED_BYTE: usize = 3;
const THUMB_HIGH_BITS: u8 = 0xF8;
const THUMB_FIRST_HALF: u8 = 0xF0;
const THUMB_SECOND_HALF: u8 = 0xF8;
const THUMB_ADDRESS_BITS: u8 = 0x07;
const RESUME_SHIFT: u8 = 3;
const SEARCHED_TOGETHER: usize = 32;
const HALFWORDS_SEARCHED_TOGETHER_BYTES: usize = 8;
const LOWEST_BIT_OF_EACH: u64 = 0x0001_0001_0001_0001;
const HIGHEST_BIT_OF_EACH: u64 = 0x8000_8000_8000_8000;
const THUMB_HIGH_BITS_OF_EACH: u64 = 0xF800_F800_F800_F800;
const THUMB_FIRST_HALF_IN_EACH: u64 = 0xF000_F000_F000_F000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequentialBranches {
    X86,
    ArmThumb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequentialConversion {
    pub branches: SequentialBranches,
    pub start: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanState {
    at: u64,
    recent_branches: u8,
}

struct Scanned {
    to: ScanState,
    steps: u64,
}

#[derive(Debug)]
pub struct BranchCheckpoints {
    conversion: SequentialConversion,
    next: ScanState,
    unscanned: Vec<u8>,
    checkpoints: VecDeque<u8>,
    first_checkpoint: u64,
    most_checkpoints: usize,
    every_checkpoint_held: bool,
}

impl ScanState {
    pub const fn at(self) -> u64 {
        self.at
    }
}

pub fn checkpoints_held_bytes(reach: u64) -> u64 {
    let spacing = u64::try_from(CHECKPOINT_SPACING).unwrap_or(u64::MAX);
    reach
        .checked_div(spacing)
        .unwrap_or(0)
        .saturating_add(2)
        .checked_next_power_of_two()
        .unwrap_or(u64::MAX)
}

impl BranchCheckpoints {
    pub fn new(conversion: SequentialConversion, dictionary: u32) -> Self {
        let reach = usize::try_from(dictionary).unwrap_or(usize::MAX);
        let mut checkpoints = VecDeque::new();
        let every_checkpoint_held = checkpoints.try_reserve(1).is_ok();
        checkpoints.push_back(0);
        Self {
            conversion,
            next: ScanState {
                at: 0,
                recent_branches: 0,
            },
            unscanned: Vec::new(),
            checkpoints,
            first_checkpoint: 0,
            most_checkpoints: (reach / CHECKPOINT_SPACING).saturating_add(2),
            every_checkpoint_held,
        }
    }

    pub fn bytes_held(&self) -> u64 {
        let checkpoints = u64::try_from(self.checkpoints.capacity()).unwrap_or(u64::MAX);
        checkpoints.saturating_add(bytes_held_by(&self.unscanned))
    }

    pub fn observe(&mut self, settled: &[u8]) -> DecodingWork {
        self.unscanned.extend_from_slice(settled);
        let unscanned_at = self.next.at;
        let mut boundaries = Boundaries {
            next: self.boundary_after_the_last_checkpoint(),
            crossed: Vec::new(),
        };
        let Scanned { to: next, steps } = scan(
            &mut self.unscanned,
            unscanned_at,
            self.conversion,
            self.next,
            Writing::No,
            &mut boundaries,
        );
        for state in boundaries.crossed {
            self.record(state);
        }
        let scanned = usize::try_from(next.at.saturating_sub(unscanned_at)).unwrap_or(usize::MAX);
        self.unscanned.drain(..scanned.min(self.unscanned.len()));
        self.next = next;
        work_to_scan(settled.len(), steps)
    }

    pub fn resume_point_before(&self, position: u64) -> Option<ScanState> {
        if !self.every_checkpoint_held {
            return None;
        }
        let recorded = u64::try_from(self.checkpoints.len()).ok()?;
        let last = self
            .first_checkpoint
            .saturating_add(recorded)
            .checked_sub(1)?;
        let index = position.checked_div(spacing()).unwrap_or(0).min(last);
        let state = self.checkpoint(index)?;
        if state.at <= position {
            return Some(state);
        }
        self.checkpoint(index.checked_sub(1)?)
    }

    pub fn convert_back(&self, from: ScanState, bytes: &mut [u8]) -> DecodingWork {
        let mut no_boundaries = Boundaries {
            next: u64::MAX,
            crossed: Vec::new(),
        };
        let scanned = scan(
            bytes,
            from.at,
            self.conversion,
            from,
            Writing::Yes,
            &mut no_boundaries,
        );
        work_to_scan(bytes.len(), scanned.steps)
    }

    fn boundary_after_the_last_checkpoint(&self) -> u64 {
        let recorded = u64::try_from(self.checkpoints.len()).unwrap_or(u64::MAX);
        self.first_checkpoint
            .saturating_add(recorded)
            .saturating_mul(spacing())
    }

    fn checkpoint(&self, index: u64) -> Option<ScanState> {
        let in_ring = usize::try_from(index.checked_sub(self.first_checkpoint)?).ok()?;
        let packed = *self.checkpoints.get(in_ring)?;
        Some(ScanState {
            at: index
                .saturating_mul(spacing())
                .saturating_add(u64::from(packed >> RESUME_SHIFT)),
            recent_branches: packed & X86_MASK_BITS,
        })
    }

    fn record(&mut self, state: ScanState) {
        let resumes_after = state.at.checked_rem(spacing()).unwrap_or(0);
        let resumes_after = u8::try_from(resumes_after).unwrap_or(u8::MAX);
        if self.checkpoints.len() < self.most_checkpoints
            && self.checkpoints.try_reserve(1).is_err()
        {
            self.every_checkpoint_held = false;
            return;
        }
        self.checkpoints
            .push_back((resumes_after << RESUME_SHIFT) | (state.recent_branches & X86_MASK_BITS));
        if self.checkpoints.len() > self.most_checkpoints {
            self.checkpoints.pop_front();
            self.first_checkpoint = self.first_checkpoint.saturating_add(1);
        }
    }
}

fn work_to_scan(bytes: usize, steps: u64) -> DecodingWork {
    DecodingWork::BranchesConvertedAgain {
        bytes: u64::try_from(bytes).unwrap_or(u64::MAX),
        steps,
    }
}

fn spacing() -> u64 {
    u64::try_from(CHECKPOINT_SPACING).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writing {
    Yes,
    No,
}

struct Boundaries {
    next: u64,
    crossed: Vec<ScanState>,
}

impl Boundaries {
    fn reached(&mut self, at_a_step: ScanState) {
        while self.next <= at_a_step.at {
            self.crossed.push(at_a_step);
            self.next = self.next.saturating_add(spacing());
        }
    }

    fn passed_before(&mut self, step_at: u64, state_at: impl Fn(u64) -> ScanState) {
        while self.next < step_at {
            self.crossed.push(state_at(self.next));
            self.next = self.next.saturating_add(spacing());
        }
    }
}

fn scan(
    bytes: &mut [u8],
    first_at: u64,
    conversion: SequentialConversion,
    from: ScanState,
    writing: Writing,
    boundaries: &mut Boundaries,
) -> Scanned {
    let place = Place {
        first_at,
        start: conversion.start,
    };
    match conversion.branches {
        SequentialBranches::X86 => x86(bytes, place, from, writing, boundaries),
        SequentialBranches::ArmThumb => arm_thumb(bytes, place, from, writing, boundaries),
    }
}

#[derive(Debug, Clone, Copy)]
struct Place {
    first_at: u64,
    start: u32,
}

impl Place {
    fn index_of(self, at: u64) -> usize {
        usize::try_from(at.saturating_sub(self.first_at)).unwrap_or(usize::MAX)
    }

    fn at(self, index: usize) -> u64 {
        self.first_at
            .saturating_add(u64::try_from(index).unwrap_or(u64::MAX))
    }

    fn position(self, index: usize, ahead: u32) -> i32 {
        let at = self.at(index) & u64::from(u32::MAX);
        let at = u32::try_from(at).unwrap_or(0);
        i32::from_ne_bytes(
            self.start
                .wrapping_add(at)
                .wrapping_add(ahead)
                .to_ne_bytes(),
        )
    }
}

fn x86(
    bytes: &mut [u8],
    place: Place,
    from: ScanState,
    writing: Writing,
    boundaries: &mut Boundaries,
) -> Scanned {
    let mut index = place.index_of(from.at);
    let mut recent = from.recent_branches;
    let mut last_branch = index.wrapping_sub(1);
    let steps_end = bytes
        .len()
        .saturating_sub(X86_BRANCH_BYTES.saturating_sub(1));
    let state_at = |index: usize, last_branch: usize, recent: u8| ScanState {
        at: place.at(index),
        recent_branches: shifted_since(recent, index.wrapping_sub(last_branch)),
    };
    let mut steps = 0u64;
    while index < steps_end {
        steps = steps.saturating_add(1);
        boundaries.reached(state_at(index, last_branch, recent));
        let Some(&[opcode, _, _, _, highest]) = bytes
            .get(index..)
            .and_then(<[u8]>::first_chunk::<X86_BRANCH_BYTES>)
        else {
            break;
        };
        if opcode != X86_CALL && opcode != X86_JUMP {
            let next = next_x86_branch(bytes, index.saturating_add(1), steps_end);
            boundaries.passed_before(place.at(next), |at| {
                state_at(place.index_of(at), last_branch, recent)
            });
            index = next;
            continue;
        }
        recent = shifted_since(recent, index.wrapping_sub(last_branch));
        last_branch = index;
        if recent != 0 {
            let mask = usize::from(recent);
            let masked_byte = X86_MASK_BYTE
                .get(mask)
                .and_then(|back| usize::try_from(*back).ok())
                .and_then(|back| bytes.get(index.saturating_add(4).saturating_sub(back)))
                .copied()
                .unwrap_or(0);
            if !X86_MASK_ALLOWED.get(mask).copied().unwrap_or(false)
                || is_an_address_high_byte(masked_byte)
            {
                recent = recent.wrapping_shl(1) | 1;
                index = index.saturating_add(1);
                continue;
            }
        }
        if is_an_address_high_byte(highest) {
            if writing == Writing::Yes {
                let position = place.position(index, X86_POSITION_AHEAD);
                write_x86_address(bytes, index, recent, position);
            }
            index = index.saturating_add(X86_BRANCH_BYTES);
        } else {
            recent = recent.wrapping_shl(1) | 1;
            index = index.saturating_add(1);
        }
    }
    Scanned {
        to: state_at(index, last_branch, recent),
        steps,
    }
}

fn next_x86_branch(bytes: &[u8], from: usize, steps_end: usize) -> usize {
    first_matching(bytes, from, steps_end, is_an_x86_branch).unwrap_or(steps_end.max(from))
}

fn first_matching(bytes: &[u8], from: usize, end: usize, wanted: fn(u8) -> bool) -> Option<usize> {
    let ahead = bytes.get(from..end.min(bytes.len()))?;
    let mut searched = 0usize;
    for block in ahead.chunks(SEARCHED_TOGETHER) {
        let any = block
            .iter()
            .fold(false, |found, byte| found | wanted(*byte));
        if any && let Some(found) = block.iter().position(|byte| wanted(*byte)) {
            return Some(from.saturating_add(searched).saturating_add(found));
        }
        searched = searched.saturating_add(block.len());
    }
    None
}

const fn is_an_x86_branch(byte: u8) -> bool {
    byte | 1 == X86_JUMP
}

fn shifted_since(recent: u8, since: usize) -> u8 {
    if since == 0 || since > X86_FARTHEST_MASKED_BYTE {
        return 0;
    }
    let shift = u32::try_from(since.saturating_sub(1)).unwrap_or(0);
    recent.wrapping_shl(shift) & X86_MASK_BITS
}

fn write_x86_address(bytes: &mut [u8], index: usize, recent: u8, position: i32) {
    let Some(address) = index
        .checked_add(1)
        .and_then(|first| bytes.get_mut(first..))
        .and_then(<[u8]>::first_chunk_mut::<4>)
    else {
        return;
    };
    let mut source = i32::from_le_bytes(*address);
    let destination = loop {
        let destination = source.wrapping_add(position);
        let Some(tested_byte) = X86_MASK_BYTE
            .get(usize::from(recent))
            .filter(|_| recent != 0)
        else {
            break destination;
        };
        let shift = tested_byte.saturating_mul(8);
        let tested = destination
            .wrapping_shr(24u32.wrapping_sub(shift))
            .to_le_bytes()[0];
        if !is_an_address_high_byte(tested) {
            break destination;
        }
        source = destination ^ 1i32.wrapping_shl(32u32.wrapping_sub(shift)).wrapping_sub(1);
    };
    let [low, middle, high, top] = destination.to_le_bytes();
    let sign = if top & 1 == 0 { 0x00 } else { 0xFF };
    *address = [low, middle, high, sign];
}

const fn is_an_address_high_byte(byte: u8) -> bool {
    byte == 0x00 || byte == 0xFF
}

fn arm_thumb(
    bytes: &mut [u8],
    place: Place,
    from: ScanState,
    writing: Writing,
    boundaries: &mut Boundaries,
) -> Scanned {
    let mut index = place.index_of(from.at);
    let steps_end = bytes
        .len()
        .saturating_sub(THUMB_BRANCH_BYTES.saturating_sub(1));
    let state_at = |index: usize| ScanState {
        at: place.at(index),
        recent_branches: 0,
    };
    let mut steps = 0u64;
    while index < steps_end {
        steps = steps.saturating_add(1);
        boundaries.reached(state_at(index));
        let next = next_thumb_branch(bytes, index, steps_end);
        if next != index {
            boundaries.passed_before(place.at(next), |at| ScanState {
                at,
                recent_branches: 0,
            });
            index = next;
            continue;
        }
        let Some(halves) = bytes
            .get_mut(index..)
            .and_then(<[u8]>::first_chunk_mut::<THUMB_BRANCH_BYTES>)
        else {
            break;
        };
        if writing == Writing::Yes {
            let [b0, b1, b2, b3] = *halves;
            let source = (i32::from(b1 & THUMB_ADDRESS_BITS) << 19)
                | (i32::from(b0) << 11)
                | (i32::from(b3 & THUMB_ADDRESS_BITS) << 8)
                | i32::from(b2);
            let position = place.position(index, THUMB_POSITION_AHEAD);
            let destination = source.wrapping_shl(1).wrapping_add(position) >> 1;
            let [low, high, upper, _] = destination.to_le_bytes();
            *halves = [
                (destination >> 11).to_le_bytes()[0],
                THUMB_FIRST_HALF | ((upper >> 3) & THUMB_ADDRESS_BITS),
                low,
                THUMB_SECOND_HALF | (high & THUMB_ADDRESS_BITS),
            ];
        }
        index = index.saturating_add(THUMB_BRANCH_BYTES);
    }
    Scanned {
        to: state_at(index),
        steps,
    }
}

fn next_thumb_branch(bytes: &[u8], from: usize, steps_end: usize) -> usize {
    let mut index = from;
    while index < steps_end {
        let Some(ahead) = bytes.get(index..) else {
            break;
        };
        if ahead
            .first_chunk::<HALFWORDS_SEARCHED_TOGETHER_BYTES>()
            .is_some_and(|together| !holds_a_thumb_first_half(u64::from_le_bytes(*together)))
        {
            index = index.saturating_add(HALFWORDS_SEARCHED_TOGETHER_BYTES);
            continue;
        }
        let searched = steps_end
            .saturating_sub(index)
            .min(HALFWORDS_SEARCHED_TOGETHER_BYTES);
        let found = (0..searched)
            .step_by(THUMB_HALFWORD_BYTES)
            .find(|at| ahead.get(*at..).is_some_and(starts_with_a_thumb_branch));
        if let Some(found) = found {
            return index.saturating_add(found);
        }
        index = index.saturating_add(searched.next_multiple_of(THUMB_HALFWORD_BYTES));
    }
    first_step_not_before(steps_end, from, index)
}

fn first_step_not_before(steps_end: usize, from: usize, reached: usize) -> usize {
    let steps = steps_end
        .saturating_sub(from)
        .div_ceil(THUMB_HALFWORD_BYTES);
    from.saturating_add(steps.saturating_mul(THUMB_HALFWORD_BYTES))
        .min(reached)
}

fn starts_with_a_thumb_branch(bytes: &[u8]) -> bool {
    bytes
        .first_chunk::<THUMB_BRANCH_BYTES>()
        .is_some_and(|[_, first, _, second]| {
            is_a_thumb_first_half(*first) && is_a_thumb_second_half(*second)
        })
}

const fn holds_a_thumb_first_half(halfwords: u64) -> bool {
    let zero_where_one_starts = (halfwords & THUMB_HIGH_BITS_OF_EACH) ^ THUMB_FIRST_HALF_IN_EACH;
    let borrowed = zero_where_one_starts.wrapping_sub(LOWEST_BIT_OF_EACH);
    borrowed & !zero_where_one_starts & HIGHEST_BIT_OF_EACH != 0
}

const fn is_a_thumb_second_half(byte: u8) -> bool {
    byte & THUMB_HIGH_BITS == THUMB_SECOND_HALF
}

const fn is_a_thumb_first_half(byte: u8) -> bool {
    byte & THUMB_HIGH_BITS == THUMB_FIRST_HALF
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use lzma_rust2::FilterConfig;
    use lzma_rust2::filter::StreamFilter;

    use super::{
        BranchCheckpoints, CHECKPOINT_SPACING, SequentialBranches, SequentialConversion,
        X86_BRANCH_BYTES, next_thumb_branch,
    };

    const CASES: usize = 60;
    const CONTENT_BYTES: usize = 40_000;
    const WINDOWS: usize = 200;
    const LONGEST_WINDOW: usize = 274;

    struct Picks(u64);

    impl Picks {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
        }

        fn byte(&mut self) -> u8 {
            self.next().to_le_bytes()[0]
        }
    }

    fn content_rich_in_branches(branches: SequentialBranches, picks: &mut Picks) -> Vec<u8> {
        let mut content = Vec::with_capacity(CONTENT_BYTES + 8);
        while content.len() < CONTENT_BYTES {
            match (branches, picks.below(6)) {
                (SequentialBranches::X86, 0 | 1) => {
                    content.push([0xE8, 0xE9][picks.below(2)]);
                    content.extend((0..3).map(|_| picks.byte()));
                    content.push([0x00, 0xFF][picks.below(2)]);
                }
                (SequentialBranches::X86, 2) => content.push([0x00, 0xFF, 0xE8][picks.below(3)]),
                (SequentialBranches::X86, 3) => {
                    content.extend((0..2 + picks.below(3)).map(|_| [0xE8, 0xE9][picks.below(2)]));
                    content.extend((0..picks.below(4)).map(|_| [0x00, 0xFF, 0x12][picks.below(3)]));
                }
                (SequentialBranches::ArmThumb, 0..=2) => {
                    if picks.below(4) == 0 {
                        content.push(picks.byte());
                    }
                    content.push(picks.byte());
                    content.push(0xF0 | (picks.byte() & 0x0F));
                    content.push(picks.byte());
                    content.push(0xF8 | (picks.byte() & 0x07));
                }
                _ => content.extend((0..=picks.below(6)).map(|_| picks.byte())),
            }
        }
        content
    }

    fn decoded(conversion: SequentialConversion, encoded: &[u8]) -> Vec<u8> {
        let config = match conversion.branches {
            SequentialBranches::X86 => FilterConfig::new_bcj_x86(conversion.start),
            SequentialBranches::ArmThumb => FilterConfig::new_bcj_arm_thumb(conversion.start),
        };
        let mut filter = StreamFilter::new(&config).unwrap();
        let mut bytes = encoded.to_vec();
        filter.decode(&mut bytes);
        filter.finish();
        bytes
    }

    #[test]
    fn the_next_thumb_branch_is_the_one_a_search_of_every_halfword_finds() {
        let mut picks = Picks(0x2545_F491_4F6C_DD1D);
        for case in 0..20_000usize {
            let content: Vec<u8> = (0..4 + picks.below(40))
                .map(|_| match picks.below(8 + case % 24) {
                    0 | 1 => 0xF0 | (picks.byte() & 0x07),
                    2 | 3 => 0xF8 | (picks.byte() & 0x07),
                    _ => picks.byte(),
                })
                .collect();
            let steps_end = content.len() - 3;
            let from = picks.below(steps_end + 1);
            let every_halfword = (from..steps_end)
                .step_by(2)
                .find(|at| content[at + 1] & 0xF8 == 0xF0 && content[at + 3] & 0xF8 == 0xF8)
                .unwrap_or(from + (steps_end - from).next_multiple_of(2));
            assert_eq!(
                next_thumb_branch(&content, from, steps_end),
                every_halfword,
                "{content:02x?} from {from}"
            );
        }
    }

    #[test]
    fn content_converted_back_from_the_nearest_checkpoint_is_the_content_it_was_decoded_from() {
        for branches in [SequentialBranches::X86, SequentialBranches::ArmThumb] {
            let mut picks = Picks(0x9E37_79B9_7F4A_7C15);
            for case in 0..CASES {
                let alignment = match branches {
                    SequentialBranches::X86 => 1,
                    SequentialBranches::ArmThumb => 2,
                };
                let start = if case % 3 == 0 {
                    0
                } else {
                    u32::try_from(picks.next() >> 33).unwrap() / alignment * alignment
                };
                let conversion = SequentialConversion { branches, start };
                let encoded = content_rich_in_branches(branches, &mut picks);
                let content = decoded(conversion, &encoded);
                assert_ne!(content, encoded, "{branches:?} case {case}");
                let mut checkpoints = BranchCheckpoints::new(conversion, u32::MAX);
                let mut fed = 0;
                while fed < content.len() {
                    let piece = (1 + picks.below(9000)).min(content.len() - fed);
                    checkpoints.observe(&content[fed..fed + piece]);
                    fed += piece;
                }
                let readable = content.len() - (X86_BRANCH_BYTES - 1);
                for _ in 0..WINDOWS {
                    let from = if picks.below(2) == 0 {
                        (4096 * (1 + picks.below(readable / 4096 - 1)) + picks.below(8))
                            .min(readable - 2)
                    } else {
                        picks.below(readable - 1)
                    };
                    let to = (from + 1 + picks.below(LONGEST_WINDOW)).min(readable);
                    let resume = checkpoints
                        .resume_point_before(u64::try_from(from).unwrap())
                        .unwrap();
                    let resumes_at = usize::try_from(resume.at()).unwrap();
                    assert!(resumes_at <= from && from - resumes_at < 4096 + X86_BRANCH_BYTES);
                    let mut window = content[resumes_at..to + X86_BRANCH_BYTES - 1].to_vec();
                    checkpoints.convert_back(resume, &mut window);
                    assert_eq!(
                        window[from - resumes_at..to - resumes_at],
                        encoded[from..to],
                        "{branches:?} start {start} case {case} window {from}..{to}"
                    );
                }
            }
        }
    }

    #[test]
    fn checkpoints_beyond_the_dictionary_are_forgotten() {
        let conversion = SequentialConversion {
            branches: SequentialBranches::X86,
            start: 0,
        };
        let mut checkpoints = BranchCheckpoints::new(conversion, 8192);
        checkpoints.observe(&vec![0x90; 64 * 1024]);
        assert!(checkpoints.resume_point_before(1000).is_none());
        assert!(checkpoints.resume_point_before(60_000).is_some());
        assert!(checkpoints.checkpoints.len() <= 8192 / CHECKPOINT_SPACING + 2);
    }
}
