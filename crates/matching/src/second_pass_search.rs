use std::ops::Range;

use debar_image::{
    AnchorBytes, AnchorCase, AnchoredProgram, Displacement, GroupMalformed, LONG_ANCHOR_LENGTH,
    LogicalGroup, LogicalSignatureId, MatchingPass, PatternGroup, PatternSignatureId, ProgramId,
    SHORT_ANCHOR_LENGTH, ascii_lowercase,
};

use crate::pattern_scan::{PatternScanError, TABLE_HITS_HELD_PER_PASS, positions_within_the_pass};
use crate::settled_bytes::SettledPositions;

pub const DEFAULT_SECOND_PASS_PROGRAMS: u64 = 8_192;
const BUCKET_BITS_A_U32_INDEX_HOLDS: u32 = u32::BITS - 1;
const BUCKET_HASH_MULTIPLIER: u32 = 0x9e37_79b1;
const SHORT_ANCHOR_MASK: u32 = 0xffff;
const LONG_ANCHOR_MASK: u32 = 0xffff_ffff;
const PREFIX_FILTER_WORDS: usize = 1 << 10;
const POSITIONS_PER_BLOCK: usize = 8;
const BLOCK_BYTES: usize = POSITIONS_PER_BLOCK + SHORT_ANCHOR_LENGTH - 1;

type PrefixFilter = [u64; PREFIX_FILTER_WORDS];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SearchWork {
    pub lookups: u64,
    pub anchors_compared: u64,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    group: usize,
    program: ProgramId,
    displacement: Displacement,
}

impl Entry {
    fn hit_at(&self, position: u64) -> (u64, usize, AnchoredProgram) {
        (
            position,
            self.group,
            AnchoredProgram {
                program: self.program,
                displacement: self.displacement,
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorLength {
    Short,
    Long,
}

impl AnchorLength {
    const fn bytes(self) -> usize {
        match self {
            Self::Short => SHORT_ANCHOR_LENGTH,
            Self::Long => LONG_ANCHOR_LENGTH,
        }
    }

    const fn mask(self) -> u32 {
        match self {
            Self::Short => SHORT_ANCHOR_MASK,
            Self::Long => LONG_ANCHOR_MASK,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SearchedAnchor {
    lowered_prefix: u16,
    case: AnchorCase,
    length: AnchorLength,
    bytes: u32,
    entry: Entry,
}

impl SearchedAnchor {
    fn new(
        bytes: [u8; LONG_ANCHOR_LENGTH],
        length: AnchorLength,
        case: AnchorCase,
        entry: Entry,
    ) -> Self {
        let [first, second, _, _] = ascii_lowercase(bytes);
        let compared = match case {
            AnchorCase::Exact => bytes,
            AnchorCase::Folded => ascii_lowercase(bytes),
        };
        Self {
            lowered_prefix: u16::from_le_bytes([first, second]),
            case,
            length,
            bytes: u32::from_le_bytes(compared) & length.mask(),
            entry,
        }
    }

    const fn order_among_those_of_its_prefix(&self) -> u8 {
        match (self.case, self.length) {
            (AnchorCase::Exact, AnchorLength::Short) => 0,
            (AnchorCase::Exact, AnchorLength::Long) => 1,
            (AnchorCase::Folded, AnchorLength::Short) => 2,
            (AnchorCase::Folded, AnchorLength::Long) => 3,
        }
    }

    fn found_in(&self, window: &Window) -> bool {
        let seen = match self.case {
            AnchorCase::Exact => window.exact,
            AnchorCase::Folded => window.lowered,
        };
        window.length >= self.length.bytes() && seen & self.length.mask() == self.bytes
    }

    fn prefix_variants(&self) -> impl Iterator<Item = u16> {
        let case = self.case;
        let variants = move |byte: u8| match case {
            AnchorCase::Exact => [byte, byte],
            AnchorCase::Folded => [byte, byte.to_ascii_uppercase()],
        };
        let [first, second, _, _] = self.bytes.to_le_bytes();
        let [first, second] = [first, second].map(variants);
        first
            .into_iter()
            .flat_map(move |first| second.map(|second| u16::from_le_bytes([first, second])))
    }
}

struct Window {
    exact: u32,
    lowered: u32,
    length: usize,
}

impl Window {
    fn of(bytes: &[u8]) -> Self {
        let mut seen = [0; LONG_ANCHOR_LENGTH];
        for (slot, byte) in seen.iter_mut().zip(bytes) {
            *slot = *byte;
        }
        Self {
            exact: u32::from_le_bytes(seen),
            lowered: u32::from_le_bytes(ascii_lowercase(seen)),
            length: bytes.len().min(LONG_ANCHOR_LENGTH),
        }
    }

    fn lowered_prefix(&self) -> u16 {
        let [first, second, _, _] = self.lowered.to_le_bytes();
        u16::from_le_bytes([first, second])
    }
}

fn within([first, end]: [u32; 2]) -> Range<usize> {
    let place = |bound| usize::try_from(bound).unwrap_or(usize::MAX);
    place(first)..place(end)
}

struct Buckets {
    starts: Vec<u32>,
    anchors: Vec<SearchedAnchor>,
}

impl Buckets {
    fn holding(anchors: &[SearchedAnchor], bucket_bits: u32) -> Self {
        let bucket = |anchor: &SearchedAnchor| {
            usize::try_from(bucket_of(anchor.lowered_prefix, bucket_bits)).unwrap_or(usize::MAX)
        };
        let buckets = 1usize.checked_shl(bucket_bits).unwrap_or(0);
        let mut starts = vec![0u32; buckets.saturating_add(1)];
        for anchor in anchors {
            if let Some(held) = starts.get_mut(bucket(anchor)) {
                *held = held.saturating_add(1);
            }
        }
        let mut end = 0u32;
        for start in &mut starts {
            end = end.saturating_add(*start);
            *start = end;
        }
        let mut placed = anchors.to_vec();
        for anchor in anchors.iter().rev() {
            if let Some(start) = starts.get_mut(bucket(anchor)) {
                *start = start.saturating_sub(1);
                let place = usize::try_from(*start).unwrap_or(usize::MAX);
                if let Some(place) = placed.get_mut(place) {
                    *place = *anchor;
                }
            }
        }
        for bounds in starts.array_windows() {
            if let Some(bucket) = placed.get_mut(within(*bounds))
                && bucket.len() > 1
            {
                bucket.sort_by_key(SearchedAnchor::order_among_those_of_its_prefix);
            }
        }
        Self {
            starts,
            anchors: placed,
        }
    }
}

fn bucket_of(lowered_prefix: u16, bucket_bits: u32) -> u32 {
    u32::from(lowered_prefix)
        .wrapping_mul(BUCKET_HASH_MULTIPLIER)
        .checked_shr(u32::BITS.saturating_sub(bucket_bits))
        .unwrap_or(0)
}

fn bucket_bits_for(anchors: usize) -> u32 {
    anchors
        .checked_next_power_of_two()
        .map_or(BUCKET_BITS_A_U32_INDEX_HOLDS, usize::trailing_zeros)
        .clamp(1, BUCKET_BITS_A_U32_INDEX_HOLDS)
}

pub(crate) struct ArmedGroup<'v, 'm> {
    pub index: usize,
    pub patterns: &'v PatternGroup<'m>,
    pub logical: &'v LogicalGroup<'m>,
    pub armed: &'v [u32],
}

#[must_use]
pub fn largest_armed_search_bytes(most_programs: u64) -> u64 {
    let size_of = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX);
    let bucket_bits = bucket_bits_for(usize::try_from(most_programs).unwrap_or(usize::MAX));
    let buckets = 1u64
        .checked_shl(bucket_bits)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    most_programs
        .saturating_mul(size_of(std::mem::size_of::<SearchedAnchor>()))
        .saturating_add(buckets.saturating_mul(size_of(std::mem::size_of::<u32>())))
        .saturating_add(size_of(std::mem::size_of::<PrefixFilter>()))
}

pub(crate) struct SecondPassSearch {
    prefixes: Box<PrefixFilter>,
    bucket_bits: u32,
    bucket_starts: Vec<u32>,
    anchors: Vec<SearchedAnchor>,
    everywhere: Vec<Entry>,
}

impl SecondPassSearch {
    #[inline(never)]
    pub(crate) fn for_armed(
        groups: &[ArmedGroup<'_, '_>],
        most_programs: Option<u64>,
    ) -> Result<Option<Self>, PatternScanError> {
        let mut anchors = Vec::new();
        let mut everywhere = Vec::new();
        let mut room_for_programs = most_programs.unwrap_or(u64::MAX);
        for group in groups {
            for id in group.armed {
                let record = group
                    .logical
                    .signature(LogicalSignatureId(*id))
                    .map_err(|_| GroupMalformed::Layout)?;
                for index in 0..record.subsignature_count {
                    let index = u16::try_from(index).map_err(|_| GroupMalformed::Layout)?;
                    let subsignature = group
                        .logical
                        .subsignature(&record, index)
                        .map_err(|_| GroupMalformed::Layout)?;
                    let Some(first) = subsignature.pattern else {
                        continue;
                    };
                    if subsignature.pass != MatchingPass::Second {
                        continue;
                    }
                    for offset in 0..u32::from(subsignature.pattern_count) {
                        let pattern = group
                            .patterns
                            .signature(PatternSignatureId(first.0.saturating_add(offset)))?;
                        for segment in 0..pattern.segment_count {
                            let program =
                                ProgramId(pattern.first_program.0.saturating_add(segment));
                            let header = group.patterns.program_header(program)?;
                            if segment > 0 && header.is_armed_by_predecessor() {
                                continue;
                            }
                            let Some(room_left) = room_for_programs.checked_sub(1) else {
                                return Ok(None);
                            };
                            room_for_programs = room_left;
                            let anchor = header.anchor();
                            let entry = Entry {
                                group: group.index,
                                program,
                                displacement: anchor.displacement,
                            };
                            let (bytes, length) = match anchor.bytes {
                                AnchorBytes::Long(bytes) => (bytes, AnchorLength::Long),
                                AnchorBytes::Short([first, second]) => {
                                    ([first, second, 0, 0], AnchorLength::Short)
                                }
                                AnchorBytes::None => {
                                    everywhere.push(entry);
                                    continue;
                                }
                            };
                            anchors.push(SearchedAnchor::new(bytes, length, anchor.case, entry));
                        }
                    }
                }
            }
        }
        everywhere.shrink_to_fit();
        let bucket_bits = bucket_bits_for(anchors.len());
        let Buckets {
            starts: bucket_starts,
            anchors,
        } = Buckets::holding(&anchors, bucket_bits);
        let mut prefixes = Box::new([0; PREFIX_FILTER_WORDS]);
        for anchor in &anchors {
            for window in anchor.prefix_variants() {
                if let Some(word) = prefixes.get_mut(usize::from(window >> 6)) {
                    *word |= 1 << (window & 63);
                }
            }
        }
        Ok(Some(Self {
            prefixes,
            bucket_bits,
            bucket_starts,
            anchors,
            everywhere,
        }))
    }

    #[inline(never)]
    pub(crate) fn search(
        &self,
        settled: &SettledPositions<'_>,
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    ) -> (SearchWork, usize) {
        let bytes = settled.anchors();
        let positions = settled.count();
        let mut work = SearchWork::default();
        let mut searched_positions = positions;
        if !self.anchors.is_empty() {
            let searched = positions.min(bytes.len().saturating_sub(SHORT_ANCHOR_LENGTH - 1));
            let mut offset = 0;
            'blocks: while offset < searched {
                let block_end = offset.saturating_add(POSITIONS_PER_BLOCK);
                let block = bytes
                    .get(offset..)
                    .and_then(<[u8]>::first_chunk::<BLOCK_BYTES>);
                if block_end > searched || block.is_none_or(|block| self.block_may_hold(block)) {
                    for at in offset..block_end.min(searched) {
                        if self.search_at(bytes, at, settled.position(at), hits, &mut work) {
                            searched_positions = at.saturating_add(1);
                            break 'blocks;
                        }
                    }
                }
                offset = block_end;
            }
        }
        if !self.everywhere.is_empty() {
            searched_positions = searched_positions
                .min(positions_within_the_pass(hits.len(), self.everywhere.len()));
            for offset in 0..searched_positions {
                let position = settled.position(offset);
                hits.extend(self.everywhere.iter().map(|entry| entry.hit_at(position)));
            }
        }
        (work, searched_positions)
    }

    fn block_may_hold(&self, block: &[u8; BLOCK_BYTES]) -> bool {
        block.windows(SHORT_ANCHOR_LENGTH).fold(0, |held, window| {
            held | window
                .first_chunk::<SHORT_ANCHOR_LENGTH>()
                .map_or(0, |prefix| {
                    self.word_shifted_to(u16::from_le_bytes(*prefix))
                })
        }) & 1
            != 0
    }

    fn word_shifted_to(&self, window: u16) -> u64 {
        self.prefixes
            .get(usize::from(window >> 6))
            .map_or(0, |word| word >> (window & 63))
    }

    fn search_at(
        &self,
        bytes: &[u8],
        offset: usize,
        position: u64,
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
        work: &mut SearchWork,
    ) -> bool {
        let Some(window) = bytes.get(offset..) else {
            return false;
        };
        let held = window
            .first_chunk::<SHORT_ANCHOR_LENGTH>()
            .is_some_and(|prefix| self.word_shifted_to(u16::from_le_bytes(*prefix)) & 1 != 0);
        if held {
            let compared = self.anchored_at(window, position, hits);
            work.lookups = work.lookups.saturating_add(1);
            work.anchors_compared = work.anchors_compared.saturating_add(compared);
            return hits.len() >= TABLE_HITS_HELD_PER_PASS;
        }
        false
    }

    #[inline(never)]
    fn anchored_at(
        &self,
        bytes: &[u8],
        position: u64,
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    ) -> u64 {
        let window = Window::of(bytes);
        let prefix = window.lowered_prefix();
        let bucket = usize::try_from(bucket_of(prefix, self.bucket_bits)).unwrap_or(usize::MAX);
        let first = self.bucket_starts.get(bucket);
        let end = bucket
            .checked_add(1)
            .and_then(|next| self.bucket_starts.get(next));
        let (Some(first), Some(end)) = (first, end) else {
            return 0;
        };
        let bucket = self.anchors.get(within([*first, *end])).unwrap_or_default();
        hits.extend(
            bucket
                .iter()
                .filter(|anchor| anchor.lowered_prefix == prefix && anchor.found_in(&window))
                .map(|anchor| anchor.entry.hit_at(position)),
        );
        u64::try_from(bucket.len()).unwrap_or(u64::MAX)
    }

    pub(crate) fn state_bytes(&self) -> usize {
        std::mem::size_of::<PrefixFilter>()
            .saturating_add(
                self.bucket_starts
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u32>()),
            )
            .saturating_add(
                self.anchors
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SearchedAnchor>()),
            )
            .saturating_add(
                self.everywhere
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Entry>()),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_holds_each_anchor_of_its_prefixes_once_exact_and_short_ones_first() {
        let anchors: Vec<SearchedAnchor> = (0..600u32)
            .map(|number| {
                let [first, second, ..] = (number % 37 * 211).to_le_bytes();
                let length = if number % 3 == 0 {
                    AnchorLength::Long
                } else {
                    AnchorLength::Short
                };
                let case = if number % 5 < 2 {
                    AnchorCase::Folded
                } else {
                    AnchorCase::Exact
                };
                let entry = Entry {
                    group: 0,
                    program: ProgramId(number),
                    displacement: Displacement {
                        nearest: 0,
                        farthest: 0,
                    },
                };
                SearchedAnchor::new([first, second, 1, 2], length, case, entry)
            })
            .collect();

        for (count, bucket_bits) in [(600, 1), (600, 3), (600, 10), (60, 10)] {
            let anchors = &anchors[..count];
            let buckets = Buckets::holding(anchors, bucket_bits);
            assert_eq!(buckets.starts.len(), (1 << bucket_bits) + 1);
            for (bucket, bounds) in (0u32..).zip(buckets.starts.array_windows()) {
                let held = &buckets.anchors[within(*bounds)];
                let mut expected: Vec<_> = anchors
                    .iter()
                    .filter(|anchor| bucket_of(anchor.lowered_prefix, bucket_bits) == bucket)
                    .collect();
                expected.sort_by_key(|anchor| {
                    (
                        anchor.case == AnchorCase::Folded,
                        anchor.length == AnchorLength::Long,
                        anchor.entry.program.0,
                    )
                });
                let programs = |anchor: &SearchedAnchor| anchor.entry.program.0;
                assert_eq!(
                    held.iter().map(programs).collect::<Vec<_>>(),
                    expected.into_iter().map(programs).collect::<Vec<_>>()
                );
            }
        }
    }
}
