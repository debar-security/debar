use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::byte_rarity::{MatchedContent, rarity_of, rarity_of_any_byte, spread_penalty};
use crate::model::{ByteBeside, ByteSet, ContextTest, MaskedByte, Pattern, PatternElement, Side};

pub const LONG_ANCHOR_LENGTH: usize = 4;
pub const SHORT_ANCHOR_LENGTH: usize = 2;
pub const LONGEST_BOUNDED_SPAN: u32 = 1 << 20;
pub const MOST_SEGMENTS: usize = 1024;
const BYTE_SET_LENGTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternNotCompiled {
    NothingToMatch,
    SpanTooLong,
    TooManySegments,
    ElementTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Bytes(Vec<MaskedByte>),
    OneOf(ByteSet),
    Gap {
        minimum: u32,
        maximum: u32,
    },
    Choice(Vec<Vec<MaskedByte>>),
    NoneOf {
        width: u32,
        excluded: Vec<Vec<MaskedByte>>,
    },
    PrecededBy(ContextTest),
    FollowedBy(ContextTest),
    ByteBeside(ByteBeside),
}

impl Step {
    const fn takes_no_bytes(&self) -> bool {
        matches!(
            self,
            Self::PrecededBy(_) | Self::FollowedBy(_) | Self::ByteBeside(_)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Displacement {
    pub nearest: u32,
    pub farthest: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnchorCase {
    Exact,
    Folded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    Long {
        bytes: [u8; LONG_ANCHOR_LENGTH],
        case: AnchorCase,
        displacement: Displacement,
        neighbours: AnchorNeighbours,
    },
    Short {
        bytes: [u8; SHORT_ANCHOR_LENGTH],
        case: AnchorCase,
        displacement: Displacement,
    },
    Everywhere,
}

pub const MOST_NEIGHBOURS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorCheck {
    pub offset: i8,
    pub value: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnchorNeighbours {
    pub before: [u8; MOST_NEIGHBOURS],
    pub before_length: u8,
    pub after: [u8; MOST_NEIGHBOURS],
    pub after_length: u8,
}

impl AnchorNeighbours {
    fn around(run: &[MaskedByte], start: usize, length: usize, case: AnchorCase) -> Self {
        let mut neighbours = Self::default();
        let fixed = |byte: &MaskedByte| neighbour_byte(*byte, case);
        let before: Vec<u8> = run
            .get(..start)
            .unwrap_or_default()
            .iter()
            .rev()
            .take(MOST_NEIGHBOURS)
            .map_while(fixed)
            .collect();
        for (slot, byte) in neighbours.before.iter_mut().rev().zip(&before) {
            *slot = *byte;
        }
        neighbours.before_length = u8::try_from(before.len()).unwrap_or(0);
        let after: Vec<u8> = run
            .get(start.saturating_add(length)..)
            .unwrap_or_default()
            .iter()
            .take(MOST_NEIGHBOURS)
            .map_while(fixed)
            .collect();
        for (slot, byte) in neighbours.after.iter_mut().zip(&after) {
            *slot = *byte;
        }
        neighbours.after_length = u8::try_from(after.len()).unwrap_or(0);
        neighbours
    }
}

fn neighbour_byte(byte: MaskedByte, case: AnchorCase) -> Option<u8> {
    match case {
        AnchorCase::Exact => byte.is_exact().then_some(byte.value),
        AnchorCase::Folded => folded_letter(byte).or_else(|| {
            (byte.is_exact() && !byte.value.is_ascii_alphabetic()).then_some(byte.value)
        }),
    }
}

const CASE_BIT: u8 = 0x20;
const FOLDED_LETTER_MASK: u8 = !CASE_BIT;

#[must_use]
pub fn folded_letter(byte: MaskedByte) -> Option<u8> {
    let upper = byte.value & FOLDED_LETTER_MASK;
    (byte.mask == FOLDED_LETTER_MASK && upper.is_ascii_uppercase())
        .then_some(upper.to_ascii_lowercase())
}

#[must_use]
pub fn ascii_lowercase<const LENGTH: usize>(window: [u8; LENGTH]) -> [u8; LENGTH] {
    window.map(|byte| byte.to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    steps: Vec<Step>,
    pub gap_before: u32,
    pub gap_most: Option<u32>,
    pub shortest: u32,
    pub longest: u32,
    pub anchor: Anchor,
    before: Option<ContextTest>,
    after: Option<ContextTest>,
    in_either_case: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum SegmentElement<'s> {
    Byte(MaskedByte),
    OneOf(&'s ByteSet),
    Other,
}

#[derive(Debug, Clone, Copy)]
pub struct PlacedElement<'s> {
    pub element: SegmentElement<'s>,
    pub nearest: u32,
    pub farthest: u32,
}

impl Segment {
    #[must_use]
    pub fn anchor_windows(&self) -> Vec<[u8; LONG_ANCHOR_LENGTH]> {
        let mut windows = Vec::new();
        for step in &self.steps {
            if let Step::Bytes(run) = step {
                for window in run.windows(LONG_ANCHOR_LENGTH) {
                    let anchored: Option<Vec<u8>> = window
                        .iter()
                        .map(|byte| anchor_byte(*byte).map(|(value, _)| value.to_ascii_lowercase()))
                        .collect();
                    if let Some(bytes) =
                        anchored.and_then(|bytes| <[u8; LONG_ANCHOR_LENGTH]>::try_from(bytes).ok())
                    {
                        windows.push(bytes);
                    }
                }
            }
        }
        windows.sort_unstable();
        windows.dedup();
        windows
    }

    pub fn choose_anchor_again(
        &mut self,
        content: MatchedContent,
        sharing_penalty: &dyn Fn(&[u8]) -> u32,
    ) {
        if matches!(self.anchor, Anchor::Long { .. }) {
            self.anchor = anchor_of(&self.steps, content, sharing_penalty);
        }
    }

    #[must_use]
    pub fn first_run_check(&self, displacement: Displacement) -> Option<AnchorCheck> {
        if displacement.nearest != displacement.farthest {
            return None;
        }
        let Some(Step::Bytes(run)) = self.steps.first() else {
            return None;
        };
        let anchor_at = usize::try_from(displacement.nearest).ok()?;
        let anchor_bytes = anchor_at..anchor_at.saturating_add(SHORT_ANCHOR_LENGTH);
        run.iter()
            .enumerate()
            .filter(|(at, byte)| byte.mask == u8::MAX && !anchor_bytes.contains(at))
            .filter_map(|(at, byte)| {
                let offset = i8::try_from(
                    isize::try_from(at)
                        .ok()?
                        .checked_sub(isize::try_from(anchor_at).ok()?)?,
                )
                .ok()?;
                Some(AnchorCheck {
                    offset,
                    value: byte.value,
                })
            })
            .max_by_key(|check| {
                (
                    rarity_of(&[check.value], MatchedContent::AnyBytes),
                    std::cmp::Reverse(check.offset.unsigned_abs()),
                )
            })
    }

    #[must_use]
    pub fn context_reach_before(&self) -> u32 {
        let mut shortest_so_far: u32 = 0;
        let mut reach = context_reach(self.before.as_ref());
        for step in &self.steps {
            if let Step::PrecededBy(test) = step {
                reach = reach.max(context_reach(Some(test)).saturating_sub(shortest_so_far));
            }
            shortest_so_far = shortest_so_far.saturating_add(shortest_span(step));
        }
        reach.max(self.bytes_beside_reach(Side::Before))
    }

    fn bytes_beside_reach(&self, side: Side) -> u32 {
        self.steps
            .iter()
            .filter_map(|step| match step {
                Step::ByteBeside(beside) if beside.side == side => {
                    Some(beside.farthest.saturating_add(1))
                }
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn in_either_case(self) -> Self {
        Self {
            in_either_case: true,
            ..self
        }
    }

    fn placing_step_kept_at(&self, place: &ProgramPlace) -> Option<usize> {
        let is_a_last_part =
            place.segment > 0 && place.segment.saturating_add(1) == place.segment_count;
        (is_a_last_part && self.shortest != self.longest)
            .then(|| self.step_that_places_it().unwrap_or(0))
    }

    fn step_that_places_it(&self) -> Option<usize> {
        let mut placing = PlacingRun {
            zeros_place_it: self.in_either_case,
            ..PlacingRun::default()
        };
        let mut at_its_beginning = true;
        for (index, step) in self.steps.iter().enumerate() {
            let begins_it = at_its_beginning;
            at_its_beginning &= step.takes_no_bytes();
            let Step::Bytes(run) = step else {
                continue;
            };
            let bytes: Vec<Option<u8>> = run
                .iter()
                .map(|byte| byte.is_exact_but_for_its_case().then_some(byte.value))
                .collect();
            if begins_it && begins_with_what_places_it(&bytes) {
                return Some(index);
            }
            for fixed in bytes.split(Option::is_none) {
                if placing.is_settled_by(index, fixed) {
                    return Some(index);
                }
            }
        }
        placing.step()
    }

    #[must_use]
    pub fn on_its_own(self) -> Self {
        Self {
            gap_before: 0,
            gap_most: None,
            ..self
        }
    }

    #[must_use]
    pub fn placed_elements(&self) -> Vec<PlacedElement<'_>> {
        let mut placed = Vec::new();
        let mut nearest: u32 = 0;
        let mut farthest: u32 = 0;
        let mut place = |element, (shortest, longest): (u32, u32)| {
            placed.push(PlacedElement {
                element,
                nearest,
                farthest,
            });
            nearest = nearest.saturating_add(shortest);
            farthest = farthest.saturating_add(longest);
        };
        for step in &self.steps {
            match step {
                Step::Bytes(run) => {
                    for byte in run {
                        place(SegmentElement::Byte(*byte), (1, 1));
                    }
                }
                Step::OneOf(set) => place(SegmentElement::OneOf(set), (1, 1)),
                Step::Gap { .. } | Step::Choice(_) | Step::NoneOf { .. } => {
                    place(SegmentElement::Other, step_span(step).unwrap_or((0, 0)));
                }
                Step::PrecededBy(_) | Step::FollowedBy(_) | Step::ByteBeside(_) => {}
            }
        }
        placed
    }

    #[must_use]
    pub fn context_reach_after(&self) -> u32 {
        let mut shortest_so_far: u32 = 0;
        let mut reach = context_reach(self.after.as_ref());
        for step in self.steps.iter().rev() {
            if let Step::FollowedBy(test) = step {
                reach = reach.max(context_reach(Some(test)).saturating_sub(shortest_so_far));
            }
            shortest_so_far = shortest_so_far.saturating_add(shortest_span(step));
        }
        reach.max(self.bytes_beside_reach(Side::After))
    }
}

fn shortest_span(step: &Step) -> u32 {
    step_span(step).map_or(0, |(shortest, _)| shortest)
}

fn context_reach(test: Option<&ContextTest>) -> u32 {
    test.map_or(0, |test| {
        test.sequences
            .iter()
            .map(|sequence| u32::try_from(sequence.len()).unwrap_or(u32::MAX))
            .max()
            .unwrap_or(0)
    })
}

pub fn segments_of(
    pattern: &Pattern,
    content: MatchedContent,
) -> Result<Vec<Segment>, PatternNotCompiled> {
    let before = pattern.before.clone().map(PatternElement::PrecededBy);
    let after = pattern.after.clone().map(PatternElement::FollowedBy);
    let mut pieces: Vec<Piece> = vec![Piece::default()];
    for element in before.iter().chain(&pattern.elements).chain(&after) {
        match element {
            PatternElement::Gap {
                minimum,
                maximum: None,
            } => {
                let follows_a_gap = pieces.len() > 1;
                match pieces.last_mut() {
                    Some(piece) if piece.steps.is_empty() && follows_a_gap => {
                        piece.gap_before = piece.gap_before.saturating_add(*minimum);
                        piece.gap_most = None;
                    }
                    _ => pieces.push(Piece {
                        gap_before: *minimum,
                        gap_most: None,
                        ..Piece::default()
                    }),
                }
            }
            PatternElement::PartBreak { minimum, maximum } => pieces.push(Piece {
                gap_before: *minimum,
                gap_most: *maximum,
                ..Piece::default()
            }),
            other => {
                if let Some(piece) = pieces.last_mut() {
                    piece.push(other);
                }
            }
        }
    }
    if pieces.len() > MOST_SEGMENTS {
        return Err(PatternNotCompiled::TooManySegments);
    }
    let mut segments = Vec::with_capacity(pieces.len());
    for piece in pieces {
        let piece = piece.with_its_last_test_after_it();
        let (shortest, longest) = span_of(&piece.steps)?;
        if longest == 0 {
            return Err(PatternNotCompiled::NothingToMatch);
        }
        segments.push(Segment {
            anchor: anchor_of(&piece.steps, content, &|_| 0),
            steps: piece.steps,
            gap_before: piece.gap_before,
            gap_most: piece.gap_most,
            shortest,
            longest,
            before: piece.before,
            after: piece.after,
            in_either_case: false,
        });
    }
    Ok(segments)
}

#[derive(Default)]
struct Piece {
    gap_before: u32,
    gap_most: Option<u32>,
    before: Option<ContextTest>,
    steps: Vec<Step>,
    after: Option<ContextTest>,
}

impl Piece {
    fn push(&mut self, element: &PatternElement) {
        match element {
            PatternElement::PrecededBy(test) if self.steps.is_empty() && self.before.is_none() => {
                self.before = Some(test.clone());
            }
            other => push_step(&mut self.steps, other),
        }
    }

    fn with_its_last_test_after_it(mut self) -> Self {
        if matches!(self.steps.last(), Some(Step::FollowedBy(_)))
            && let Some(Step::FollowedBy(test)) = self.steps.pop()
        {
            self.after = Some(test);
        }
        self
    }
}

fn push_step(steps: &mut Vec<Step>, element: &PatternElement) {
    match element {
        PatternElement::Byte(byte) => {
            if let Some(Step::Bytes(run)) = steps.last_mut() {
                run.push(*byte);
            } else {
                steps.push(Step::Bytes(vec![*byte]));
            }
        }
        PatternElement::OneOf(set) => steps.push(Step::OneOf(*set)),
        PatternElement::Gap { minimum, maximum }
        | PatternElement::PartBreak { minimum, maximum } => {
            steps.push(Step::Gap {
                minimum: *minimum,
                maximum: maximum.unwrap_or(*minimum),
            });
        }
        PatternElement::Choice(alternatives) => steps.push(Step::Choice(alternatives.clone())),
        PatternElement::NoneOf { width, excluded } => steps.push(Step::NoneOf {
            width: *width,
            excluded: excluded.clone(),
        }),
        PatternElement::PrecededBy(test) => steps.push(Step::PrecededBy(test.clone())),
        PatternElement::FollowedBy(test) => steps.push(Step::FollowedBy(test.clone())),
        PatternElement::ByteBeside(beside) => steps.push(Step::ByteBeside(*beside)),
    }
}

fn span_of(steps: &[Step]) -> Result<(u32, u32), PatternNotCompiled> {
    let mut shortest: u32 = 0;
    let mut longest: u32 = 0;
    for step in steps {
        let (low, high) = step_span(step)?;
        shortest = shortest.saturating_add(low);
        longest = longest
            .checked_add(high)
            .filter(|longest| *longest <= LONGEST_BOUNDED_SPAN)
            .ok_or(PatternNotCompiled::SpanTooLong)?;
    }
    Ok((shortest, longest))
}

fn step_span(step: &Step) -> Result<(u32, u32), PatternNotCompiled> {
    let length = |run: &Vec<MaskedByte>| {
        u32::try_from(run.len()).map_err(|_| PatternNotCompiled::ElementTooLarge)
    };
    Ok(match step {
        Step::Bytes(run) => {
            let length = length(run)?;
            (length, length)
        }
        Step::OneOf(_) => (1, 1),
        Step::Gap { minimum, maximum } => (*minimum, *maximum),
        Step::Choice(alternatives) => {
            let lengths = alternatives
                .iter()
                .map(length)
                .collect::<Result<Vec<u32>, _>>()?;
            (
                lengths.iter().copied().min().unwrap_or(0),
                lengths.iter().copied().max().unwrap_or(0),
            )
        }
        Step::NoneOf { width, .. } => (*width, *width),
        Step::PrecededBy(_) | Step::FollowedBy(_) | Step::ByteBeside(_) => (0, 0),
    })
}

struct AnchorCandidate {
    score: u32,
    bytes: Vec<u8>,
    case: AnchorCase,
    displacement: Displacement,
    neighbours: AnchorNeighbours,
}

fn anchor_of(
    steps: &[Step],
    content: MatchedContent,
    sharing_penalty: &dyn Fn(&[u8]) -> u32,
) -> Anchor {
    if let Some(best) = best_window(steps, LONG_ANCHOR_LENGTH, content, sharing_penalty)
        && let Ok(bytes) = <[u8; LONG_ANCHOR_LENGTH]>::try_from(best.bytes.as_slice())
    {
        return Anchor::Long {
            bytes,
            case: best.case,
            displacement: best.displacement,
            neighbours: best.neighbours,
        };
    }
    if let Some(best) = best_window(steps, SHORT_ANCHOR_LENGTH, content, &|_| 0)
        && let Ok(bytes) = <[u8; SHORT_ANCHOR_LENGTH]>::try_from(best.bytes.as_slice())
    {
        return Anchor::Short {
            bytes,
            case: best.case,
            displacement: best.displacement,
        };
    }
    Anchor::Everywhere
}

fn anchor_byte(byte: MaskedByte) -> Option<(u8, AnchorCase)> {
    if byte.is_exact() {
        return Some((byte.value, AnchorCase::Exact));
    }
    folded_letter(byte).map(|lower| (lower, AnchorCase::Folded))
}

const FOLDED_BYTE_PENALTY: u32 = 16;

fn best_window(
    steps: &[Step],
    window_length: usize,
    content: MatchedContent,
    sharing_penalty: &dyn Fn(&[u8]) -> u32,
) -> Option<AnchorCandidate> {
    let mut nearest: u32 = 0;
    let mut farthest: u32 = 0;
    let mut best: Option<AnchorCandidate> = None;
    for step in steps {
        if let Step::Bytes(run) = step {
            for (start, window) in run.windows(window_length).enumerate() {
                let Some(anchored) = window
                    .iter()
                    .map(|byte| anchor_byte(*byte))
                    .collect::<Option<Vec<(u8, AnchorCase)>>>()
                else {
                    continue;
                };
                let Ok(start) = u32::try_from(start) else {
                    continue;
                };
                let folded_bytes = anchored
                    .iter()
                    .filter(|(_, case)| *case == AnchorCase::Folded)
                    .count();
                let case = if folded_bytes == 0 {
                    AnchorCase::Exact
                } else {
                    AnchorCase::Folded
                };
                let bytes: Vec<u8> = anchored
                    .iter()
                    .map(|(byte, _)| match case {
                        AnchorCase::Exact => *byte,
                        AnchorCase::Folded => byte.to_ascii_lowercase(),
                    })
                    .collect();
                let displacement = Displacement {
                    nearest: nearest.saturating_add(start),
                    farthest: farthest.saturating_add(start),
                };
                let score = rarity_of(&bytes, content)
                    .saturating_sub(sharing_penalty(&bytes))
                    .saturating_sub(spread_penalty(
                        displacement.farthest.saturating_sub(displacement.nearest),
                    ))
                    .saturating_sub(
                        FOLDED_BYTE_PENALTY
                            .saturating_mul(u32::try_from(folded_bytes).unwrap_or(u32::MAX)),
                    );
                if best.as_ref().is_none_or(|best| score > best.score) {
                    best = Some(AnchorCandidate {
                        score,
                        bytes,
                        case,
                        displacement,
                        neighbours: AnchorNeighbours::around(
                            run,
                            usize::try_from(start).unwrap_or(usize::MAX),
                            window_length,
                            case,
                        ),
                    });
                }
            }
        }
        let (low, high) = step_span(step).unwrap_or((u32::MAX, u32::MAX));
        nearest = nearest.saturating_add(low);
        farthest = farthest.saturating_add(high);
    }
    best
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
pub struct ProgramHeader {
    pub signature: U32,
    pub segment: U32,
    pub segment_count: U32,
    pub gap_before: U32,
    pub gap_most: U32,
    pub shortest: U32,
    pub longest: U32,
    pub step_count: U32,
    pub context_flags: U32,
    pub after_reach: U32,
    pub anchor: [u8; LONG_ANCHOR_LENGTH],
    pub anchor_length: u8,
    pub anchor_case: u8,
    pub neighbour_lengths: [u8; 2],
    pub anchor_nearest: U32,
    pub anchor_farthest: U32,
    pub neighbours_before: [u8; MOST_NEIGHBOURS],
    pub neighbours_after: [u8; MOST_NEIGHBOURS],
}

impl ProgramHeader {
    #[must_use]
    pub const fn anchor_neighbours(&self) -> AnchorNeighbours {
        let [before_length, after_length] = self.neighbour_lengths;
        AnchorNeighbours {
            before: self.neighbours_before,
            before_length,
            after: self.neighbours_after,
            after_length,
        }
    }

    #[must_use]
    pub fn is_armed_by_predecessor(&self) -> bool {
        self.context_flags.get() & ARMED_BY_PREDECESSOR != 0
    }

    #[must_use]
    pub fn predecessor_found_on_its_own(&self) -> bool {
        self.context_flags.get() & PREDECESSOR_FOUND_ON_ITS_OWN != 0
    }

    #[must_use]
    pub fn successor_found_on_its_own(&self) -> bool {
        self.context_flags.get() & SUCCESSOR_FOUND_ON_ITS_OWN != 0
    }

    #[must_use]
    pub fn gap_most_before(&self) -> Option<u32> {
        (self.context_flags.get() & HAS_GAP_MOST != 0).then(|| self.gap_most.get())
    }

    #[must_use]
    pub fn successor_gap_unbounded(&self) -> bool {
        self.context_flags.get() & SUCCESSOR_GAP_UNBOUNDED != 0
    }

    #[must_use]
    pub fn anchor(&self) -> ProgramAnchor {
        let short = <[u8; SHORT_ANCHOR_LENGTH]>::try_from(
            self.anchor.get(..SHORT_ANCHOR_LENGTH).unwrap_or_default(),
        )
        .ok();
        ProgramAnchor {
            bytes: match (usize::from(self.anchor_length), short) {
                (LONG_ANCHOR_LENGTH, _) => AnchorBytes::Long(self.anchor),
                (SHORT_ANCHOR_LENGTH, Some(bytes)) => AnchorBytes::Short(bytes),
                _ => AnchorBytes::None,
            },
            case: if self.anchor_case == CASE_FOLDED {
                AnchorCase::Folded
            } else {
                AnchorCase::Exact
            },
            displacement: Displacement {
                nearest: self.anchor_nearest.get(),
                farthest: self.anchor_farthest.get(),
            },
        }
    }
}

const CONTEXT_NEGATED: u8 = 1;
const CONTEXT_SATISFIED_AT_OBJECT_EDGE: u8 = 1 << 1;
const CONTEXT_SEEN_WHERE_THE_OBJECT_ENDS_INSIDE_IT: u8 = 1 << 2;

const HAS_BEFORE: u32 = 1;
const HAS_AFTER: u32 = 2;
const HAS_GAP_MOST: u32 = 4;
const ARMED_BY_PREDECESSOR: u32 = 8;
const PREDECESSOR_FOUND_ON_ITS_OWN: u32 = 16;
const SUCCESSOR_GAP_UNBOUNDED: u32 = 32;
const SUCCESSOR_FOUND_ON_ITS_OWN: u32 = 64;
const HAS_PLACING_STEP: u32 = 128;
const CASE_EXACT: u8 = 0;
const CASE_FOLDED: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorBytes {
    Long([u8; LONG_ANCHOR_LENGTH]),
    Short([u8; SHORT_ANCHOR_LENGTH]),
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramAnchor {
    pub bytes: AnchorBytes,
    pub case: AnchorCase,
    pub displacement: Displacement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmedAnchor {
    pub bytes: Option<[u8; SHORT_ANCHOR_LENGTH]>,
    pub case: AnchorCase,
    pub displacement: Displacement,
}

impl Segment {
    #[must_use]
    pub fn is_armed_by_predecessor(&self, segment_index: u32) -> bool {
        segment_index > 0 && matches!(self.anchor, Anchor::Short { .. } | Anchor::Everywhere)
    }
}
const TAG_BYTES: u8 = 1;
const TAG_ONE_OF: u8 = 2;
const TAG_GAP: u8 = 3;
const TAG_CHOICE: u8 = 4;
const TAG_NONE_OF: u8 = 5;
const TAG_PRECEDED_BY: u8 = 6;
const TAG_FOLLOWED_BY: u8 = 7;
const TAG_BYTE_BEHIND: u8 = 8;
const TAG_BYTE_AHEAD: u8 = 9;

pub struct ProgramPlace {
    pub signature: u32,
    pub segment: u32,
    pub segment_count: u32,
    pub predecessor_found_on_its_own: bool,
    pub successor_gap_unbounded: bool,
    pub successor_found_on_its_own: bool,
}

impl ProgramPlace {
    pub const fn on_its_own(signature: u32) -> Self {
        Self {
            signature,
            segment: 0,
            segment_count: 1,
            predecessor_found_on_its_own: false,
            successor_gap_unbounded: false,
            successor_found_on_its_own: false,
        }
    }
}

pub fn encode(segment: &Segment, place: &ProgramPlace) -> Result<Vec<u8>, PatternNotCompiled> {
    let mut context_flags = 0;
    if segment.is_armed_by_predecessor(place.segment) {
        context_flags |= ARMED_BY_PREDECESSOR;
    }
    if place.predecessor_found_on_its_own {
        context_flags |= PREDECESSOR_FOUND_ON_ITS_OWN;
    }
    if place.successor_gap_unbounded {
        context_flags |= SUCCESSOR_GAP_UNBOUNDED;
    }
    if place.successor_found_on_its_own {
        context_flags |= SUCCESSOR_FOUND_ON_ITS_OWN;
    }
    let mut anchor = [0u8; LONG_ANCHOR_LENGTH];
    let mut anchor_neighbours = AnchorNeighbours::default();
    let (anchor_length, anchor_case, displacement) = match segment.anchor {
        Anchor::Long {
            bytes,
            case,
            displacement,
            neighbours,
        } => {
            anchor = bytes;
            anchor_neighbours = neighbours;
            (LONG_ANCHOR_LENGTH, case, displacement)
        }
        Anchor::Short {
            bytes,
            case,
            displacement,
        } => {
            for (slot, byte) in anchor.iter_mut().zip(bytes) {
                *slot = byte;
            }
            (SHORT_ANCHOR_LENGTH, case, displacement)
        }
        Anchor::Everywhere => (
            0,
            AnchorCase::Exact,
            Displacement {
                nearest: 0,
                farthest: 0,
            },
        ),
    };
    if segment.before.is_some() {
        context_flags |= HAS_BEFORE;
    }
    if segment.after.is_some() {
        context_flags |= HAS_AFTER;
    }
    if segment.gap_most.is_some() {
        context_flags |= HAS_GAP_MOST;
    }
    let placing_step = segment.placing_step_kept_at(place);
    if placing_step.is_some() {
        context_flags |= HAS_PLACING_STEP;
    }
    let header = ProgramHeader {
        signature: U32::new(place.signature),
        segment: U32::new(place.segment),
        segment_count: U32::new(place.segment_count),
        gap_before: U32::new(segment.gap_before),
        gap_most: U32::new(segment.gap_most.unwrap_or(0)),
        shortest: U32::new(segment.shortest),
        longest: U32::new(segment.longest),
        step_count: U32::new(
            u32::try_from(segment.steps.len()).map_err(|_| PatternNotCompiled::ElementTooLarge)?,
        ),
        context_flags: U32::new(context_flags),
        after_reach: U32::new(segment.context_reach_after()),
        anchor,
        anchor_length: u8::try_from(anchor_length)
            .map_err(|_| PatternNotCompiled::ElementTooLarge)?,
        anchor_case: match anchor_case {
            AnchorCase::Exact => CASE_EXACT,
            AnchorCase::Folded => CASE_FOLDED,
        },
        neighbour_lengths: [
            anchor_neighbours.before_length,
            anchor_neighbours.after_length,
        ],
        anchor_nearest: U32::new(displacement.nearest),
        anchor_farthest: U32::new(displacement.farthest),
        neighbours_before: anchor_neighbours.before,
        neighbours_after: anchor_neighbours.after,
    };
    let mut bytes = header.as_bytes().to_vec();
    for test in [&segment.before, &segment.after].into_iter().flatten() {
        encode_context(&mut bytes, test)?;
    }
    for step in &segment.steps {
        encode_step(&mut bytes, step)?;
    }
    if let Some(step) = placing_step {
        let step = u32::try_from(step).map_err(|_| PatternNotCompiled::ElementTooLarge)?;
        bytes.extend_from_slice(U32::new(step).as_bytes());
    }
    Ok(bytes)
}

fn encode_count(bytes: &mut Vec<u8>, count: usize) -> Result<(), PatternNotCompiled> {
    let count = u16::try_from(count).map_err(|_| PatternNotCompiled::ElementTooLarge)?;
    bytes.extend_from_slice(U16::new(count).as_bytes());
    Ok(())
}

fn encode_context(bytes: &mut Vec<u8>, test: &ContextTest) -> Result<(), PatternNotCompiled> {
    bytes.push(
        [
            (test.negated, CONTEXT_NEGATED),
            (
                test.satisfied_at_object_edge,
                CONTEXT_SATISFIED_AT_OBJECT_EDGE,
            ),
            (
                test.seen_where_the_object_ends_inside_it,
                CONTEXT_SEEN_WHERE_THE_OBJECT_ENDS_INSIDE_IT,
            ),
        ]
        .into_iter()
        .fold(0, |rules, (held, rule)| rules | if held { rule } else { 0 }),
    );
    encode_count(bytes, test.sequences.len())?;
    for sequence in &test.sequences {
        encode_count(bytes, sequence.len())?;
        for set in sequence {
            bytes.extend_from_slice(&set.0);
        }
    }
    Ok(())
}

fn encode_run(bytes: &mut Vec<u8>, run: &[MaskedByte]) -> Result<(), PatternNotCompiled> {
    encode_count(bytes, run.len())?;
    bytes.extend(run.iter().map(|byte| byte.value & byte.mask));
    bytes.extend(run.iter().map(|byte| byte.mask));
    Ok(())
}

fn encode_runs(bytes: &mut Vec<u8>, runs: &[Vec<MaskedByte>]) -> Result<(), PatternNotCompiled> {
    encode_count(bytes, runs.len())?;
    for run in runs {
        encode_run(bytes, run)?;
    }
    Ok(())
}

fn encode_step(bytes: &mut Vec<u8>, step: &Step) -> Result<(), PatternNotCompiled> {
    match step {
        Step::Bytes(run) => {
            bytes.push(TAG_BYTES);
            let length =
                u32::try_from(run.len()).map_err(|_| PatternNotCompiled::ElementTooLarge)?;
            bytes.extend_from_slice(U32::new(length).as_bytes());
            bytes.extend(run.iter().map(|byte| byte.value & byte.mask));
            bytes.extend(run.iter().map(|byte| byte.mask));
        }
        Step::OneOf(set) => {
            bytes.push(TAG_ONE_OF);
            bytes.extend_from_slice(&set.0);
        }
        Step::Gap { minimum, maximum } => {
            bytes.push(TAG_GAP);
            bytes.extend_from_slice(U32::new(*minimum).as_bytes());
            bytes.extend_from_slice(U32::new(*maximum).as_bytes());
        }
        Step::Choice(alternatives) => {
            bytes.push(TAG_CHOICE);
            encode_runs(bytes, alternatives)?;
        }
        Step::NoneOf { width, excluded } => {
            bytes.push(TAG_NONE_OF);
            bytes.extend_from_slice(U32::new(*width).as_bytes());
            encode_runs(bytes, excluded)?;
        }
        Step::PrecededBy(test) => {
            bytes.push(TAG_PRECEDED_BY);
            encode_context(bytes, test)?;
        }
        Step::FollowedBy(test) => {
            bytes.push(TAG_FOLLOWED_BY);
            encode_context(bytes, test)?;
        }
        Step::ByteBeside(ByteBeside {
            side,
            byte,
            nearest,
            farthest,
        }) => {
            let tag = match side {
                Side::Before => TAG_BYTE_BEHIND,
                Side::After => TAG_BYTE_AHEAD,
            };
            bytes.extend_from_slice(&[tag, byte.value & byte.mask, byte.mask]);
            bytes.extend_from_slice(U32::new(*nearest).as_bytes());
            bytes.extend_from_slice(U32::new(*farthest).as_bytes());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramMalformed;

const BYTES_WEIGHED_FOR_THE_RAREST: usize = 16;

#[derive(Debug, Clone, Copy)]
pub struct MaskedRun<'m> {
    pub values: &'m [u8],
    pub masks: &'m [u8],
}

impl MaskedRun<'_> {
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = MaskedByte> + '_ {
        self.values
            .iter()
            .zip(self.masks)
            .map(|(value, mask)| MaskedByte {
                value: *value,
                mask: *mask,
            })
    }

    #[must_use]
    pub fn rarest_exact_byte(&self) -> Option<usize> {
        let weighed = self
            .masks
            .iter()
            .zip(self.values)
            .take(BYTES_WEIGHED_FOR_THE_RAREST);
        let (at, _) = weighed
            .enumerate()
            .filter(|(_, (mask, _))| **mask == u8::MAX)
            .map(|(at, (_, value))| (at, rarity_of_any_byte(*value)))
            .reduce(|rarest, next| if next.1 > rarest.1 { next } else { rarest })?;
        Some(at)
    }

    #[must_use]
    pub fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() == self.values.len()
            && bytes
                .iter()
                .zip(self.values)
                .zip(self.masks)
                .all(|((byte, value), mask)| byte & mask == *value)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Runs<'m> {
    count: u16,
    bytes: &'m [u8],
}

impl<'m> Runs<'m> {
    pub fn iter(&self) -> impl Iterator<Item = Result<MaskedRun<'m>, ProgramMalformed>> + 'm {
        let mut rest = self.bytes;
        (0..self.count).map(move |_| {
            let run;
            (run, rest) = read_run(rest)?;
            Ok(run)
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ContextView<'m> {
    rules: u8,
    sequence_count: u16,
    bytes: &'m [u8],
}

impl<'m> ContextView<'m> {
    #[must_use]
    pub const fn negated(&self) -> bool {
        self.rules & CONTEXT_NEGATED != 0
    }

    #[must_use]
    pub const fn satisfied_at_object_edge(&self) -> bool {
        self.rules & CONTEXT_SATISFIED_AT_OBJECT_EDGE != 0
    }

    #[must_use]
    pub const fn seen_where_the_object_ends_inside_it(&self) -> bool {
        self.rules & CONTEXT_SEEN_WHERE_THE_OBJECT_ENDS_INSIDE_IT != 0
    }

    pub fn sequences(&self) -> impl Iterator<Item = Result<&'m [u8], ProgramMalformed>> + 'm {
        let mut rest = self.bytes;
        (0..self.sequence_count).map(move |_| {
            let (length, after) = read_u16(rest)?;
            let set_bytes = usize::from(length)
                .checked_mul(BYTE_SET_LENGTH)
                .ok_or(ProgramMalformed)?;
            let (sets, after) = after.split_at_checked(set_bytes).ok_or(ProgramMalformed)?;
            rest = after;
            Ok(sets)
        })
    }
}

#[must_use]
pub fn set_in_sequence_contains(sets: &[u8], index: usize, byte: u8) -> bool {
    index
        .checked_mul(BYTE_SET_LENGTH)
        .and_then(|start| sets.get(start.checked_add(usize::from(byte >> 3))?))
        .is_some_and(|slot| slot & (1 << (byte & 7)) != 0)
}

#[derive(Debug, Clone, Copy)]
pub enum StepView<'m> {
    Bytes(MaskedRun<'m>),
    OneOf(&'m [u8; BYTE_SET_LENGTH]),
    Gap { minimum: u32, maximum: u32 },
    Choice(Runs<'m>),
    NoneOf { width: u32, excluded: Runs<'m> },
    PrecededBy(ContextView<'m>),
    FollowedBy(ContextView<'m>),
    ByteBeside(ByteBeside),
}

#[derive(Clone, Copy)]
pub struct ProgramView<'m> {
    pub header: &'m ProgramHeader,
    pub before: Option<ContextView<'m>>,
    pub after: Option<ContextView<'m>>,
    steps: &'m [u8],
}

#[derive(Clone)]
pub struct Steps<'m> {
    bytes: &'m [u8],
    left: u32,
    behind_the_stop: u32,
}

impl Steps<'_> {
    pub fn stopping_before(self, step: u32) -> Result<Self, ProgramMalformed> {
        Ok(Self {
            left: step,
            behind_the_stop: self.left.checked_sub(step).ok_or(ProgramMalformed)?,
            ..self
        })
    }

    #[must_use]
    pub fn from_the_stop(self) -> Self {
        Self {
            left: self.behind_the_stop,
            behind_the_stop: 0,
            ..self
        }
    }
}

impl<'m> Iterator for Steps<'m> {
    type Item = Result<StepView<'m>, ProgramMalformed>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        Some(read_step(self.bytes).map(|(step, bytes)| {
            self.bytes = bytes;
            step
        }))
    }
}

impl<'m> ProgramView<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, ProgramMalformed> {
        let (header, mut rest) =
            ProgramHeader::ref_from_prefix(bytes).map_err(|_| ProgramMalformed)?;
        let flags = header.context_flags.get();
        let mut before = None;
        let mut after = None;
        if flags & HAS_BEFORE != 0 {
            let view;
            (view, rest) = read_context(rest)?;
            before = Some(view);
        }
        if flags & HAS_AFTER != 0 {
            let view;
            (view, rest) = read_context(rest)?;
            after = Some(view);
        }
        Ok(Self {
            header,
            before,
            after,
            steps: rest,
        })
    }

    #[must_use]
    pub fn steps(&self) -> Steps<'m> {
        Steps {
            bytes: self.steps,
            left: self.header.step_count.get(),
            behind_the_stop: 0,
        }
    }

    #[must_use]
    pub fn placing_step(&self) -> Option<u32> {
        if self.header.context_flags.get() & HAS_PLACING_STEP == 0 {
            return None;
        }
        let (_, step) = U32::ref_from_suffix(self.steps).ok()?;
        Some(step.get()).filter(|step| *step < self.header.step_count.get())
    }

    #[must_use]
    pub fn armed_anchor(&self) -> Option<ArmedAnchor> {
        if !self.header.is_armed_by_predecessor() {
            return None;
        }
        let anchor = self.header.anchor();
        Some(ArmedAnchor {
            bytes: match anchor.bytes {
                AnchorBytes::Short(bytes) => Some(bytes),
                AnchorBytes::Long(_) | AnchorBytes::None => None,
            },
            case: anchor.case,
            displacement: anchor.displacement,
        })
    }

    #[must_use]
    pub fn gap_most(&self) -> Option<u32> {
        self.header.gap_most_before()
    }

    #[must_use]
    pub fn only_run(&self) -> Option<MaskedRun<'m>> {
        if self.header.step_count.get() != 1 || self.before.is_some() || self.after.is_some() {
            return None;
        }
        match self.steps().next()? {
            Ok(StepView::Bytes(run)) => Some(run),
            _ => None,
        }
    }
}

const FIXED_BYTES_THAT_PLACE_A_PART: usize = 3;

fn begins_with_what_places_it(bytes: &[Option<u8>]) -> bool {
    bytes
        .first_chunk::<FIXED_BYTES_THAT_PLACE_A_PART>()
        .is_some_and(|first| {
            first.iter().all(Option::is_some) && first.iter().any(|byte| *byte != Some(0))
        })
}

#[derive(Default)]
struct PlacingRun {
    zeros_place_it: bool,
    longest: usize,
    longest_at: Option<usize>,
    longest_is_of_zeros: bool,
    pair_at: Option<usize>,
}

impl PlacingRun {
    fn is_settled_by(&mut self, step: usize, fixed: &[Option<u8>]) -> bool {
        for from in 0..fixed.len() {
            let window = fixed.get(from..).unwrap_or_default();
            let length = window.len().min(FIXED_BYTES_THAT_PLACE_A_PART);
            let of_zeros =
                !self.zeros_place_it && window.iter().take(2).all(|byte| *byte == Some(0));
            if length == FIXED_BYTES_THAT_PLACE_A_PART && !of_zeros {
                return true;
            }
            if length < self.longest {
                continue;
            }
            self.longest = length;
            self.longest_at = Some(step);
            self.longest_is_of_zeros = of_zeros;
            if length == 2 && !of_zeros {
                self.pair_at.get_or_insert(step);
            }
        }
        false
    }

    fn step(&self) -> Option<usize> {
        self.pair_at
            .filter(|_| self.longest_is_of_zeros)
            .or(self.longest_at)
    }
}

fn read_u16(bytes: &[u8]) -> Result<(u16, &[u8]), ProgramMalformed> {
    let (value, rest) = U16::read_from_prefix(bytes).map_err(|_| ProgramMalformed)?;
    Ok((value.get(), rest))
}

fn read_u32(bytes: &[u8]) -> Result<(u32, &[u8]), ProgramMalformed> {
    let (value, rest) = U32::read_from_prefix(bytes).map_err(|_| ProgramMalformed)?;
    Ok((value.get(), rest))
}

fn read_context(bytes: &[u8]) -> Result<(ContextView<'_>, &[u8]), ProgramMalformed> {
    let (&rules, rest) = bytes.split_first().ok_or(ProgramMalformed)?;
    let (sequence_count, after_count) = read_u16(rest)?;
    let mut cursor = after_count;
    for _ in 0..sequence_count {
        let (length, after) = read_u16(cursor)?;
        let set_bytes = usize::from(length)
            .checked_mul(BYTE_SET_LENGTH)
            .ok_or(ProgramMalformed)?;
        cursor = after.get(set_bytes..).ok_or(ProgramMalformed)?;
    }
    let consumed = after_count
        .len()
        .checked_sub(cursor.len())
        .ok_or(ProgramMalformed)?;
    Ok((
        ContextView {
            rules,
            sequence_count,
            bytes: after_count.get(..consumed).ok_or(ProgramMalformed)?,
        },
        cursor,
    ))
}

fn read_run(bytes: &[u8]) -> Result<(MaskedRun<'_>, &[u8]), ProgramMalformed> {
    let (length, rest) = read_u16(bytes)?;
    let length = usize::from(length);
    let (values, rest) = rest.split_at_checked(length).ok_or(ProgramMalformed)?;
    let (masks, rest) = rest.split_at_checked(length).ok_or(ProgramMalformed)?;
    Ok((MaskedRun { values, masks }, rest))
}

fn read_runs(bytes: &[u8]) -> Result<(Runs<'_>, &[u8]), ProgramMalformed> {
    let (count, after_count) = read_u16(bytes)?;
    let mut cursor = after_count;
    for _ in 0..count {
        (_, cursor) = read_run(cursor)?;
    }
    let consumed = after_count
        .len()
        .checked_sub(cursor.len())
        .ok_or(ProgramMalformed)?;
    Ok((
        Runs {
            count,
            bytes: after_count.get(..consumed).ok_or(ProgramMalformed)?,
        },
        cursor,
    ))
}

#[cold]
#[inline(never)]
fn read_context_step(tag: u8, rest: &[u8]) -> Result<(StepView<'_>, &[u8]), ProgramMalformed> {
    let placed = match tag {
        TAG_PRECEDED_BY => StepView::PrecededBy,
        TAG_FOLLOWED_BY => StepView::FollowedBy,
        _ => return Err(ProgramMalformed),
    };
    let (test, rest) = read_context(rest)?;
    Ok((placed(test), rest))
}

fn read_step(bytes: &[u8]) -> Result<(StepView<'_>, &[u8]), ProgramMalformed> {
    let (tag, rest) = bytes.split_first().ok_or(ProgramMalformed)?;
    match *tag {
        TAG_BYTES => {
            let (length, rest) = read_u32(rest)?;
            let length = usize::try_from(length).map_err(|_| ProgramMalformed)?;
            let (values, rest) = rest.split_at_checked(length).ok_or(ProgramMalformed)?;
            let (masks, rest) = rest.split_at_checked(length).ok_or(ProgramMalformed)?;
            Ok((StepView::Bytes(MaskedRun { values, masks }), rest))
        }
        TAG_ONE_OF => {
            let (set, rest) = rest
                .split_first_chunk::<BYTE_SET_LENGTH>()
                .ok_or(ProgramMalformed)?;
            Ok((StepView::OneOf(set), rest))
        }
        TAG_GAP => {
            let (minimum, rest) = read_u32(rest)?;
            let (maximum, rest) = read_u32(rest)?;
            Ok((StepView::Gap { minimum, maximum }, rest))
        }
        TAG_CHOICE => {
            let (runs, rest) = read_runs(rest)?;
            Ok((StepView::Choice(runs), rest))
        }
        TAG_NONE_OF => {
            let (width, rest) = read_u32(rest)?;
            let (excluded, rest) = read_runs(rest)?;
            Ok((StepView::NoneOf { width, excluded }, rest))
        }
        TAG_BYTE_BEHIND | TAG_BYTE_AHEAD => {
            let ([value, mask], rest) = rest.split_first_chunk::<2>().ok_or(ProgramMalformed)?;
            let (nearest, rest) = read_u32(rest)?;
            let (farthest, rest) = read_u32(rest)?;
            Ok((
                StepView::ByteBeside(ByteBeside {
                    side: if *tag == TAG_BYTE_BEHIND {
                        Side::Before
                    } else {
                        Side::After
                    },
                    byte: MaskedByte {
                        value: *value,
                        mask: *mask,
                    },
                    nearest,
                    farthest,
                }),
                rest,
            ))
        }
        tag => read_context_step(tag, rest),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn test_of(length: usize) -> ContextTest {
        ContextTest {
            sequences: vec![vec![ByteSet::of(*b"x"); length]],
            negated: false,
            satisfied_at_object_edge: false,
            seen_where_the_object_ends_inside_it: false,
        }
    }

    #[test]
    fn a_segment_reaches_as_far_past_its_ends_as_the_tests_inside_it_do() {
        let bytes = |text: &[u8]| -> Vec<PatternElement> {
            text.iter()
                .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                .collect()
        };
        let mut elements = bytes(b"a");
        elements.push(PatternElement::PrecededBy(test_of(4)));
        elements.extend(bytes(b"bcd"));
        elements.push(PatternElement::FollowedBy(test_of(9)));
        elements.extend(bytes(b"ef"));
        let pattern = Pattern {
            before: Some(test_of(2)),
            elements,
            after: Some(test_of(5)),
        };
        let segments = segments_of(&pattern, MatchedContent::AnyBytes).unwrap();
        let reaches: Vec<(u32, u32)> = segments
            .iter()
            .map(|segment| {
                (
                    segment.context_reach_before(),
                    segment.context_reach_after(),
                )
            })
            .collect();
        assert_eq!(reaches, [(3, 7)]);
    }

    fn step_that_places(body: &str) -> Option<usize> {
        step_that_places_in(body, |segment| segment)
    }

    fn step_that_places_in(body: &str, as_read: fn(Segment) -> Segment) -> Option<usize> {
        let byte = |value: u8, mask: u8| PatternElement::Byte(MaskedByte { value, mask });
        let elements = body
            .chars()
            .map(|written| match written {
                '?' => PatternElement::Byte(MaskedByte::ANY),
                '4' => byte(0x40, 0xf0),
                '0' => byte(0, 0xff),
                '*' => PatternElement::Gap {
                    minimum: 0,
                    maximum: Some(5),
                },
                '<' => PatternElement::ByteBeside(ByteBeside {
                    side: Side::Before,
                    byte: MaskedByte::exactly(b'z'),
                    nearest: 1,
                    farthest: 3,
                }),
                '|' => PatternElement::Choice(vec![
                    vec![MaskedByte::exactly(b'x')],
                    vec![MaskedByte::exactly(b'y'); 3],
                ]),
                'A'..='Z' => byte(u8::try_from(written).unwrap(), !0x20),
                _ => byte(u8::try_from(written).unwrap(), 0xff),
            })
            .collect();
        let pattern = Pattern {
            before: None,
            elements,
            after: None,
        };
        let segment = segments_of(&pattern, MatchedContent::AnyBytes)
            .unwrap()
            .remove(0);
        as_read(segment).step_that_places_it()
    }

    #[test]
    fn a_part_is_placed_by_its_first_three_fixed_bytes_or_the_most_it_has() {
        for (body, step) in [
            ("abc|def", 0),
            ("ab|cde", 2),
            ("ab|cde|fgh", 2),
            ("ab|cd|e", 2),
            ("ab|c", 0),
            ("a|b", 2),
            ("ABC|def", 0),
            ("ab?c|def", 2),
            ("ab4c|def", 2),
            ("ab*cd", 2),
            ("|00ab|cde", 1),
        ] {
            assert_eq!(step_that_places(body), Some(step), "{body}");
        }
        assert_eq!(step_that_places("?|?"), None);
    }

    #[test]
    fn zeros_place_a_part_only_where_nothing_else_does() {
        for (body, step) in [
            ("000|abc", 2),
            ("000|ab", 0),
            ("ab|000", 0),
            ("ab|cd|000", 0),
            ("ab|00", 0),
            ("00|00", 2),
            ("00a|bcd", 0),
            ("|00a|bcd", 3),
            ("|0ab|cde", 1),
            ("<00a|bcd", 1),
            ("<000|bcd", 3),
            ("|<00a|bcd", 4),
            ("00|ab|cd", 4),
            ("ab|cd|00", 0),
            ("a|000", 2),
        ] {
            assert_eq!(step_that_places(body), Some(step), "{body}");
        }
    }

    #[test]
    fn zeros_place_a_part_read_in_either_case_as_any_other_byte_does() {
        for (body, step) in [
            ("000|abc", 0),
            ("|00a|bcd", 1),
            ("ab|000", 2),
            ("ab|00", 2),
            ("00|ab|c", 2),
        ] {
            assert_eq!(
                step_that_places_in(body, Segment::in_either_case),
                Some(step),
                "{body}"
            );
        }
    }

    #[test]
    fn a_last_part_of_several_lengths_alone_keeps_the_step_that_places_it() {
        let pattern = |last: Vec<PatternElement>| Pattern {
            before: None,
            elements: [
                PatternElement::Byte(MaskedByte::exactly(b'a')),
                PatternElement::PartBreak {
                    minimum: 0,
                    maximum: None,
                },
            ]
            .into_iter()
            .chain(last)
            .collect(),
            after: None,
        };
        let choice = PatternElement::Choice(vec![
            vec![MaskedByte::exactly(b'x')],
            vec![MaskedByte::exactly(b'y'); 2],
        ]);
        let fixed = (*b"bcd").map(|byte| PatternElement::Byte(MaskedByte::exactly(byte)));
        let of_one_length = pattern(fixed.to_vec());
        let of_several = pattern([choice].into_iter().chain(fixed).collect());
        let kept = |pattern: &Pattern, segment: u32, segment_count: u32| {
            let segments = segments_of(pattern, MatchedContent::AnyBytes).unwrap();
            let program = encode(
                &segments[usize::try_from(segment).unwrap()],
                &ProgramPlace {
                    segment,
                    segment_count,
                    ..ProgramPlace::on_its_own(0)
                },
            )
            .unwrap();
            let view = ProgramView::read(&program).unwrap();
            assert_eq!(
                view.steps().flatten().count(),
                usize::try_from(view.header.step_count.get()).unwrap()
            );
            view.placing_step()
        };
        assert_eq!(kept(&of_several, 1, 2), Some(1));
        assert_eq!(kept(&of_several, 1, 3), None);
        assert_eq!(kept(&of_several, 0, 2), None);
        assert_eq!(kept(&of_one_length, 1, 2), None);
    }

    #[test]
    fn a_step_that_places_a_part_is_refused_when_the_program_has_no_such_step() {
        let body = Pattern {
            before: None,
            elements: vec![
                PatternElement::Byte(MaskedByte::exactly(b'a')),
                PatternElement::Choice(vec![
                    vec![MaskedByte::exactly(b'x')],
                    vec![MaskedByte::exactly(b'y'); 2],
                ]),
            ],
            after: None,
        };
        let segments = segments_of(&body, MatchedContent::AnyBytes).unwrap();
        let place = ProgramPlace {
            segment: 1,
            segment_count: 2,
            ..ProgramPlace::on_its_own(0)
        };
        let mut program = encode(&segments[0], &place).unwrap();
        let steps = ProgramView::read(&program).unwrap().header.step_count.get();
        for (step, read) in [(steps - 1, Some(steps - 1)), (steps, None)] {
            let word = program.len() - 4;
            program[word..].copy_from_slice(&step.to_le_bytes());
            assert_eq!(ProgramView::read(&program).unwrap().placing_step(), read);
        }
    }
}
