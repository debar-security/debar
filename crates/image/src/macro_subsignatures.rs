use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::logical_group::LogicalSignatureId;
use crate::model::{
    Category, MACRO_GROUPS, MacroGroup, MacroSubsignature, MaskedByte, Placement, SignatureGroup,
    Subsignature,
};
use crate::most_at_one_start::most_matching_at_one_start;
use crate::pattern_group::PatternSignatureId;
use crate::pattern_program::{
    PatternNotCompiled, PlacedElement, ProgramPlace, Segment, SegmentElement, encode,
};

const LONGEST_MEETING_RUN: usize = 3;
const THE_ONLY_PART: u32 = 0;
const FIRST_OF_SEVERAL_PARTS: u32 = 1;
const SHORTEST_MEETING_RUN: usize = 2;
const BYTE_WITHOUT_ITS_CASE: u8 = !0x20;
const ENDS_AFTER_THE_START: u32 = 0;
const ENDS_BEFORE_THE_END: u32 = 1;
const SEEN_FOR_A_GROUP: u32 = 0;
const SEEN_AS_A_PART: u32 = 1;
const NO_MOST: u32 = 0;
const HAS_A_MOST: u32 = 1;

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct Header {
    macros: U32,
    bodies: U32,
    observers: U32,
    chains: U32,
    distances: U32,
    parts_beside: U32,
    match_reach: U32,
    matches_at_one_start: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct MacroEntry {
    logical: U32,
    index: U16,
    group: u8,
    reserved: u8,
    minimum: U16,
    maximum: U16,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct RunEntry {
    length: U32,
    ends: U32,
    distance: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct BodyEntry {
    run: RunEntry,
    first_observer: U32,
    observers: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct ObserverEntry {
    part: U32,
    seen: U32,
    by: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct ChainEntry {
    logical: U32,
    index: U32,
    first_distance: U32,
    parts: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Debug, Clone, Copy)]
#[repr(C)]
struct DistanceEntry {
    least: U32,
    has_a_most: U32,
    most: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct PartBesideEntry {
    group: U32,
    pattern: U32,
    segment: U32,
    run: RunEntry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MacroBodyId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChainId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEnd {
    AfterTheStart(u32),
    BeforeTheEnd(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeetingRun {
    pub length: u32,
    pub end: RunEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeenFor {
    Group(MacroGroup),
    Chain(ChainId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroObserver {
    pub part: u32,
    pub seen_for: SeenFor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartDistance {
    pub least: u32,
    pub most: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct Chain<'m> {
    pub signature: LogicalSignatureId,
    pub index: u16,
    distances: &'m [DistanceEntry],
}

#[derive(Debug, Clone, Copy)]
struct MacroRecord {
    signature: LogicalSignatureId,
    index: u16,
    subsignature: MacroSubsignature,
}

struct PendingBody {
    segment: Segment,
    observers: Vec<MacroObserver>,
}

struct PendingChain {
    signature: LogicalSignatureId,
    index: u16,
    distances: Vec<PartDistance>,
}

struct BodyOfAGroup {
    group: MacroGroup,
    category: Category,
    segments: Vec<Segment>,
}

pub struct PartBeside {
    pub group: SignatureGroup,
    pub pattern: PatternSignatureId,
    pub segment: u32,
    pub run: MeetingRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingBodyId(usize);

pub struct NewBody {
    pub id: PendingBodyId,
    pub segment: Segment,
    pub category: Category,
    pub placement: Placement,
}

#[derive(Default)]
pub struct PendingMacros {
    macros: Vec<MacroRecord>,
    bodies: Vec<PendingBody>,
    body_of: BTreeMap<(Vec<u8>, Category, Placement), PendingBodyId>,
    chains: Vec<PendingChain>,
    bodies_of_groups: Vec<BodyOfAGroup>,
    parts_beside: Vec<PartBeside>,
    parts_beside_reach: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacrosMalformed {
    Layout,
    UnknownGroup(u8),
}

#[derive(Debug)]
pub enum BodyNotSeen {
    TooMany,
    NotCompiled(PatternNotCompiled),
}

impl From<std::num::TryFromIntError> for BodyNotSeen {
    fn from(_: std::num::TryFromIntError) -> Self {
        Self::TooMany
    }
}

impl PendingMacros {
    pub fn record(
        &mut self,
        signature: LogicalSignatureId,
        subsignatures: &[Subsignature],
    ) -> Result<(), std::num::TryFromIntError> {
        for (index, subsignature) in subsignatures.iter().enumerate() {
            if let Subsignature::Macro(subsignature) = subsignature {
                self.macros.push(MacroRecord {
                    signature,
                    index: u16::try_from(index)?,
                    subsignature: *subsignature,
                });
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.macros.is_empty()
    }

    pub fn macro_count(&self) -> usize {
        self.macros.len()
    }

    pub fn body_of_a_group(
        &mut self,
        group: MacroGroup,
        category: Category,
        segments: Vec<Segment>,
    ) {
        self.bodies_of_groups.push(BodyOfAGroup {
            group,
            category,
            segments,
        });
    }

    pub fn body_before_a_macro(
        &mut self,
        (signature, index): (LogicalSignatureId, u16),
        (category, placement): (Category, Placement),
        segments: Vec<Segment>,
    ) -> Result<Vec<NewBody>, BodyNotSeen> {
        let chain = ChainId(u32::try_from(self.chains.len())?);
        self.chains.push(PendingChain {
            signature,
            index,
            distances: segments
                .iter()
                .map(|segment| PartDistance {
                    least: segment.gap_before,
                    most: segment.gap_most,
                })
                .collect(),
        });
        self.see_each_part(segments, SeenFor::Chain(chain), category, placement)
    }

    pub fn bodies_waited_for(&mut self) -> Result<Vec<NewBody>, BodyNotSeen> {
        let waited_for: BTreeSet<MacroGroup> = self
            .macros
            .iter()
            .map(|record| record.subsignature.group)
            .collect();
        let mut new = Vec::new();
        for body in std::mem::take(&mut self.bodies_of_groups) {
            if waited_for.contains(&body.group) {
                new.extend(self.see_each_part(
                    body.segments,
                    SeenFor::Group(body.group),
                    body.category,
                    Placement::Anywhere,
                )?);
            }
        }
        Ok(new)
    }

    fn see_each_part(
        &mut self,
        segments: Vec<Segment>,
        seen_for: SeenFor,
        category: Category,
        placement: Placement,
    ) -> Result<Vec<NewBody>, BodyNotSeen> {
        let several = segments.len() > 1;
        let mut new = Vec::new();
        for (index, segment) in segments.into_iter().enumerate() {
            let part = if several {
                u32::try_from(index)?.saturating_add(FIRST_OF_SEVERAL_PARTS)
            } else {
                THE_ONLY_PART
            };
            let placement = if index == 0 {
                placement
            } else {
                Placement::Anywhere
            };
            let segment = segment.on_its_own();
            let bytes =
                encode(&segment, &ProgramPlace::on_its_own(0)).map_err(BodyNotSeen::NotCompiled)?;
            let id = *self
                .body_of
                .entry((bytes, category, placement))
                .or_insert_with(|| {
                    let id = PendingBodyId(self.bodies.len());
                    self.bodies.push(PendingBody {
                        segment: segment.clone(),
                        observers: Vec::new(),
                    });
                    new.push(NewBody {
                        id,
                        segment,
                        category,
                        placement,
                    });
                    id
                });
            if let Some(body) = self.bodies.get_mut(id.0) {
                body.observers.push(MacroObserver { part, seen_for });
            }
        }
        Ok(new)
    }

    pub fn furthest_part_of_a_group(&self) -> Option<u32> {
        self.bodies
            .iter()
            .flat_map(|body| &body.observers)
            .filter(|observer| matches!(observer.seen_for, SeenFor::Group(_)))
            .map(|observer| observer.part)
            .max()
            .filter(|part| *part > FIRST_OF_SEVERAL_PARTS)
    }

    pub fn see_beside(
        &mut self,
        group: SignatureGroup,
        pattern: PatternSignatureId,
        segments: &[Segment],
        furthest: u32,
    ) -> Result<(), std::num::TryFromIntError> {
        let before_the_furthest = usize::try_from(furthest.saturating_sub(FIRST_OF_SEVERAL_PARTS))?;
        if segments.len() <= 1 {
            return Ok(());
        }
        for (index, segment) in segments.iter().take(before_the_furthest).enumerate() {
            self.parts_beside_reach = self.parts_beside_reach.max(reach_of(segment));
            self.parts_beside.push(PartBeside {
                group,
                pattern,
                segment: u32::try_from(index)?,
                run: run_met_first(segment),
            });
        }
        Ok(())
    }

    fn in_the_order_met(&self) -> Vec<(PendingBodyId, MeetingRun)> {
        let mut bodies: Vec<(PendingBodyId, MeetingRun, u32)> = self
            .bodies
            .iter()
            .enumerate()
            .map(|(id, body)| {
                let first_part = body
                    .observers
                    .iter()
                    .map(|observer| observer.part)
                    .min()
                    .unwrap_or(THE_ONLY_PART);
                (PendingBodyId(id), run_met_first(&body.segment), first_part)
            })
            .collect();
        bodies.sort_by_key(|(id, run, first_part)| (Reverse(run.length), *first_part, id.0));
        bodies.into_iter().map(|(id, run, _)| (id, run)).collect()
    }

    pub fn numbers_of_bodies(&self) -> Result<BTreeMap<usize, MacroBodyId>, BodyNotSeen> {
        self.in_the_order_met()
            .into_iter()
            .enumerate()
            .map(|(number, (id, _))| Ok((id.0, MacroBodyId(u32::try_from(number)?))))
            .collect()
    }

    fn match_reach(&self) -> u32 {
        self.bodies
            .iter()
            .map(|body| reach_of(&body.segment))
            .fold(self.parts_beside_reach, u32::max)
    }
}

impl PendingBodyId {
    pub fn number_in(self, numbers: &BTreeMap<usize, MacroBodyId>) -> Option<MacroBodyId> {
        numbers.get(&self.0).copied()
    }
}

fn reach_of(segment: &Segment) -> u32 {
    segment
        .longest
        .saturating_mul(2)
        .saturating_add(segment.longest.saturating_sub(segment.shortest))
        .saturating_add(segment.context_reach_after())
}

fn plain_byte(element: &PlacedElement<'_>) -> Option<u8> {
    match element.element {
        SegmentElement::Byte(byte) => byte_of_either_case(byte),
        SegmentElement::OneOf(_) | SegmentElement::Other => None,
    }
}

fn byte_of_either_case(byte: MaskedByte) -> Option<u8> {
    (byte.is_exact() || byte.mask == BYTE_WITHOUT_ITS_CASE).then_some(byte.value)
}

fn plain_bytes_from<'e>(
    elements: &'e [PlacedElement<'e>],
    first: usize,
) -> impl Iterator<Item = u8> + 'e {
    elements
        .iter()
        .skip(first)
        .take(LONGEST_MEETING_RUN)
        .map_while(plain_byte)
}

fn begins_with_two_zeroes(elements: &[PlacedElement<'_>], first: usize) -> bool {
    plain_bytes_from(elements, first)
        .take(SHORTEST_MEETING_RUN)
        .all(|byte| byte == 0)
}

fn run_met_first(segment: &Segment) -> MeetingRun {
    let elements = segment.placed_elements();
    let length_at = |first: usize| plain_bytes_from(&elements, first).count();
    let first = first_element_of_the_run(&elements);
    let length = u32::try_from(length_at(first)).unwrap_or(u32::MAX);
    let (nearest, farthest) = elements
        .get(first)
        .map_or((0, 0), |element| (element.nearest, element.farthest));
    let shortest_after = segment
        .shortest
        .saturating_sub(nearest)
        .saturating_sub(length);
    let longest_after = segment
        .longest
        .saturating_sub(farthest)
        .saturating_sub(length);
    let end = if nearest < farthest && shortest_after == longest_after {
        RunEnd::BeforeTheEnd(shortest_after)
    } else {
        RunEnd::AfterTheStart(nearest.saturating_add(length))
    };
    MeetingRun { length, end }
}

fn first_element_of_the_run(elements: &[PlacedElement<'_>]) -> usize {
    let length_at = |first: usize| plain_bytes_from(elements, first).count();
    let whole = LONGEST_MEETING_RUN.min(elements.len());
    if length_at(0) == whole && plain_bytes_from(elements, 0).any(|byte| byte != 0) {
        return 0;
    }
    let last = elements.len().saturating_sub(SHORTEST_MEETING_RUN);
    let mut latest_longest: Option<(usize, usize)> = None;
    let mut first_longest_with_more_than_zeroes: Option<(usize, usize)> = None;
    for first in 0..=last {
        let length = length_at(first);
        if length > 0 && latest_longest.is_none_or(|(longest, _)| length >= longest) {
            latest_longest = Some((length, first));
        }
        let Some((longest, from)) = latest_longest else {
            continue;
        };
        if begins_with_two_zeroes(elements, from) {
            continue;
        }
        if longest >= LONGEST_MEETING_RUN {
            return from;
        }
        if longest >= SHORTEST_MEETING_RUN
            && first_longest_with_more_than_zeroes.is_none_or(|(held, _)| longest > held)
        {
            first_longest_with_more_than_zeroes = Some((longest, from));
        }
    }
    match (latest_longest, first_longest_with_more_than_zeroes) {
        (Some((_, latest)), Some((_, held))) if begins_with_two_zeroes(elements, latest) => held,
        (Some((_, latest)), _) => latest,
        (None, _) => 0,
    }
}

impl From<MeetingRun> for RunEntry {
    fn from(run: MeetingRun) -> Self {
        let (ends, distance) = match run.end {
            RunEnd::AfterTheStart(distance) => (ENDS_AFTER_THE_START, distance),
            RunEnd::BeforeTheEnd(distance) => (ENDS_BEFORE_THE_END, distance),
        };
        Self {
            length: U32::new(run.length),
            ends: U32::new(ends),
            distance: U32::new(distance),
        }
    }
}

impl RunEntry {
    fn run(&self) -> Result<MeetingRun, MacrosMalformed> {
        let distance = self.distance.get();
        Ok(MeetingRun {
            length: self.length.get(),
            end: match self.ends.get() {
                ENDS_AFTER_THE_START => RunEnd::AfterTheStart(distance),
                ENDS_BEFORE_THE_END => RunEnd::BeforeTheEnd(distance),
                _ => return Err(MacrosMalformed::Layout),
            },
        })
    }
}

impl From<PartDistance> for DistanceEntry {
    fn from(distance: PartDistance) -> Self {
        Self {
            least: U32::new(distance.least),
            has_a_most: U32::new(distance.most.map_or(NO_MOST, |_| HAS_A_MOST)),
            most: U32::new(distance.most.unwrap_or(0)),
        }
    }
}

impl From<MacroObserver> for ObserverEntry {
    fn from(observer: MacroObserver) -> Self {
        let (seen, by) = match observer.seen_for {
            SeenFor::Group(group) => (SEEN_FOR_A_GROUP, u32::from(group.number())),
            SeenFor::Chain(chain) => (SEEN_AS_A_PART, chain.0),
        };
        Self {
            part: U32::new(observer.part),
            seen: U32::new(seen),
            by: U32::new(by),
        }
    }
}

impl From<&MacroRecord> for MacroEntry {
    fn from(record: &MacroRecord) -> Self {
        Self {
            logical: U32::new(record.signature.0),
            index: U16::new(record.index),
            group: record.subsignature.group.number(),
            reserved: 0,
            minimum: U16::new(record.subsignature.minimum),
            maximum: U16::new(record.subsignature.maximum),
        }
    }
}

pub fn build(mut pending: PendingMacros) -> Result<Vec<u8>, std::num::TryFromIntError> {
    pending
        .macros
        .sort_by_key(|record| (record.signature, record.index));
    pending
        .parts_beside
        .sort_by_key(|part| (part.group, part.pattern, part.segment));
    let macros: Vec<MacroEntry> = pending.macros.iter().map(MacroEntry::from).collect();
    let mut bodies = Vec::with_capacity(pending.bodies.len());
    let mut observers: Vec<ObserverEntry> = Vec::new();
    for (id, run) in pending.in_the_order_met() {
        let Some(body) = pending.bodies.get_mut(id.0) else {
            continue;
        };
        body.observers.sort_by_key(|observer| observer.part);
        bodies.push(BodyEntry {
            run: run.into(),
            first_observer: U32::new(u32::try_from(observers.len())?),
            observers: U32::new(u32::try_from(body.observers.len())?),
        });
        observers.extend(body.observers.iter().copied().map(ObserverEntry::from));
    }
    let mut distances: Vec<DistanceEntry> = Vec::new();
    let mut chains = Vec::with_capacity(pending.chains.len());
    for chain in &pending.chains {
        chains.push(ChainEntry {
            logical: U32::new(chain.signature.0),
            index: U32::new(u32::from(chain.index)),
            first_distance: U32::new(u32::try_from(distances.len())?),
            parts: U32::new(u32::try_from(chain.distances.len())?),
        });
        distances.extend(chain.distances.iter().copied().map(DistanceEntry::from));
    }
    let parts_beside: Vec<PartBesideEntry> = pending
        .parts_beside
        .iter()
        .map(|part| PartBesideEntry {
            group: U32::new(part.group.0),
            pattern: U32::new(part.pattern.0),
            segment: U32::new(part.segment),
            run: part.run.into(),
        })
        .collect();
    let segments: Vec<&Segment> = pending.bodies.iter().map(|body| &body.segment).collect();
    let count = |length: usize| u32::try_from(length).map(U32::new);
    let header = Header {
        macros: count(macros.len())?,
        bodies: count(bodies.len())?,
        observers: count(observers.len())?,
        chains: count(chains.len())?,
        distances: count(distances.len())?,
        parts_beside: count(parts_beside.len())?,
        match_reach: U32::new(pending.match_reach()),
        matches_at_one_start: count(most_matching_at_one_start(&segments))?,
    };
    Ok([
        header.as_bytes(),
        macros.as_bytes(),
        bodies.as_bytes(),
        observers.as_bytes(),
        chains.as_bytes(),
        distances.as_bytes(),
        parts_beside.as_bytes(),
    ]
    .concat())
}

#[derive(Clone, Copy)]
pub struct MacroSubsignatures<'m> {
    header: &'m Header,
    macros: &'m [MacroEntry],
    bodies: &'m [BodyEntry],
    observers: &'m [ObserverEntry],
    chains: &'m [ChainEntry],
    distances: &'m [DistanceEntry],
    parts_beside: &'m [PartBesideEntry],
}

fn entries<T: FromBytes + Immutable + KnownLayout + Unaligned>(
    bytes: &[u8],
    count: U32,
) -> Result<(&[T], &[u8]), MacrosMalformed> {
    let count = usize::try_from(count.get()).map_err(|_| MacrosMalformed::Layout)?;
    <[T]>::ref_from_prefix_with_elems(bytes, count).map_err(|_| MacrosMalformed::Layout)
}

fn part_of<T>(entries: &[T], first: U32, count: U32) -> Result<&[T], MacrosMalformed> {
    let first = usize::try_from(first.get()).map_err(|_| MacrosMalformed::Layout)?;
    let count = usize::try_from(count.get()).map_err(|_| MacrosMalformed::Layout)?;
    entries
        .get(first..first.saturating_add(count))
        .ok_or(MacrosMalformed::Layout)
}

fn numbered<T>(entries: &[T], number: u32) -> Result<&T, MacrosMalformed> {
    usize::try_from(number)
        .ok()
        .and_then(|number| entries.get(number))
        .ok_or(MacrosMalformed::Layout)
}

impl<'m> MacroSubsignatures<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, MacrosMalformed> {
        let (header, rest) = Header::ref_from_prefix(bytes).map_err(|_| MacrosMalformed::Layout)?;
        let (macros, rest) = entries::<MacroEntry>(rest, header.macros)?;
        let (bodies, rest) = entries(rest, header.bodies)?;
        let (observers, rest) = entries(rest, header.observers)?;
        let (chains, rest) = entries(rest, header.chains)?;
        let (distances, rest) = entries(rest, header.distances)?;
        let (parts_beside, rest) = entries(rest, header.parts_beside)?;
        if !rest.is_empty() {
            return Err(MacrosMalformed::Layout);
        }
        if let Some(entry) = macros.iter().find(|entry| entry.group >= MACRO_GROUPS) {
            return Err(MacrosMalformed::UnknownGroup(entry.group));
        }
        Ok(Self {
            header,
            macros,
            bodies,
            observers,
            chains,
            distances,
            parts_beside,
        })
    }

    #[must_use]
    pub const fn macro_count(&self) -> usize {
        self.macros.len()
    }

    #[must_use]
    pub const fn part_count(&self) -> usize {
        self.distances.len()
    }

    #[must_use]
    pub fn matches_at_one_start(&self) -> u32 {
        self.header.matches_at_one_start.get()
    }

    #[must_use]
    pub fn match_reach(&self) -> u32 {
        self.header.match_reach.get()
    }

    #[must_use]
    pub fn macro_at(&self, signature: LogicalSignatureId, index: u16) -> Option<MacroSubsignature> {
        let at = self
            .macros
            .binary_search_by_key(&(signature.0, index), |entry| {
                (entry.logical.get(), entry.index.get())
            })
            .ok()?;
        let entry = self.macros.get(at)?;
        Some(MacroSubsignature {
            group: MacroGroup::numbered(entry.group)?,
            minimum: entry.minimum.get(),
            maximum: entry.maximum.get(),
        })
    }

    pub fn run_of(&self, body: MacroBodyId) -> Result<MeetingRun, MacrosMalformed> {
        numbered(self.bodies, body.0)?.run.run()
    }

    pub fn observers_of(
        &self,
        body: MacroBodyId,
    ) -> Result<
        impl ExactSizeIterator<Item = Result<MacroObserver, MacrosMalformed>> + 'm,
        MacrosMalformed,
    > {
        let body = numbered(self.bodies, body.0)?;
        Ok(
            part_of(self.observers, body.first_observer, body.observers)?
                .iter()
                .map(|entry| {
                    let by = entry.by.get();
                    Ok(MacroObserver {
                        part: entry.part.get(),
                        seen_for: match entry.seen.get() {
                            SEEN_FOR_A_GROUP => SeenFor::Group(
                                u8::try_from(by)
                                    .ok()
                                    .and_then(MacroGroup::numbered)
                                    .ok_or(MacrosMalformed::Layout)?,
                            ),
                            SEEN_AS_A_PART => SeenFor::Chain(ChainId(by)),
                            _ => return Err(MacrosMalformed::Layout),
                        },
                    })
                }),
        )
    }

    pub fn chain(&self, chain: ChainId) -> Result<Chain<'m>, MacrosMalformed> {
        let entry = numbered(self.chains, chain.0)?;
        Ok(Chain {
            signature: LogicalSignatureId(entry.logical.get()),
            index: u16::try_from(entry.index.get()).map_err(|_| MacrosMalformed::Layout)?,
            distances: part_of(self.distances, entry.first_distance, entry.parts)?,
        })
    }

    #[must_use]
    pub fn holds_a_body_before(&self, signature: LogicalSignatureId, index: u16) -> bool {
        let wanted = (signature.0, u32::from(index));
        self.chains
            .binary_search_by_key(&wanted, |entry| (entry.logical.get(), entry.index.get()))
            .is_ok()
    }

    pub fn signatures_with_a_macro_of(
        &self,
        group: MacroGroup,
    ) -> impl Iterator<Item = LogicalSignatureId> + '_ {
        self.macros
            .iter()
            .filter(move |entry| entry.group == group.number())
            .map(|entry| LogicalSignatureId(entry.logical.get()))
    }

    #[must_use]
    pub const fn sees_parts_beside(&self) -> bool {
        !self.parts_beside.is_empty()
    }

    pub fn part_beside(
        &self,
        group: SignatureGroup,
        pattern: PatternSignatureId,
        segment: u32,
    ) -> Result<Option<MeetingRun>, MacrosMalformed> {
        self.parts_beside
            .binary_search_by_key(&(group.0, pattern.0, segment), |entry| {
                (entry.group.get(), entry.pattern.get(), entry.segment.get())
            })
            .ok()
            .and_then(|at| self.parts_beside.get(at))
            .map(|entry| entry.run.run())
            .transpose()
    }
}

impl Chain<'_> {
    #[must_use]
    pub const fn parts(&self) -> usize {
        self.distances.len()
    }

    #[must_use]
    pub fn distance_before(&self, part: usize) -> Option<PartDistance> {
        self.distances.get(part).map(|entry| PartDistance {
            least: entry.least.get(),
            most: (entry.has_a_most.get() != NO_MOST).then(|| entry.most.get()),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::byte_rarity::MatchedContent;
    use crate::model::{Pattern, PatternElement};
    use crate::pattern_program::segments_of;

    fn segment_written(body: &str) -> Segment {
        let elements = body
            .chars()
            .map(|written| match written {
                '?' => PatternElement::Byte(MaskedByte::ANY),
                '0' => PatternElement::Byte(MaskedByte::exactly(0)),
                '|' => PatternElement::Choice(vec![
                    vec![MaskedByte::exactly(b'x')],
                    vec![MaskedByte::exactly(b'y'); 3],
                ]),
                'A'..='Z' => PatternElement::Byte(MaskedByte {
                    value: u8::try_from(written).unwrap(),
                    mask: BYTE_WITHOUT_ITS_CASE,
                }),
                _ => PatternElement::Byte(MaskedByte::exactly(u8::try_from(written).unwrap())),
            })
            .collect();
        let pattern = Pattern {
            before: None,
            elements,
            after: None,
        };
        segments_of(&pattern, MatchedContent::AnyBytes)
            .unwrap()
            .remove(0)
    }

    #[test]
    fn a_body_is_met_where_the_plain_run_it_is_looked_for_by_ends() {
        use RunEnd::{AfterTheStart, BeforeTheEnd};
        for (body, length, end) in [
            ("abcd", 3, AfterTheStart(3)),
            ("ab", 2, AfterTheStart(2)),
            ("ABCD", 3, AfterTheStart(3)),
            ("ab?cdef", 3, AfterTheStart(6)),
            ("?ab?", 2, AfterTheStart(3)),
            ("ab?cd", 2, AfterTheStart(5)),
            ("ab?00", 2, AfterTheStart(2)),
            ("000abc", 3, AfterTheStart(5)),
            ("a|bcd", 3, BeforeTheEnd(0)),
            ("a|bcd?", 3, BeforeTheEnd(1)),
            ("|bc|", 2, AfterTheStart(3)),
        ] {
            assert_eq!(
                run_met_first(&segment_written(body)),
                MeetingRun { length, end },
                "{body}"
            );
        }
    }

    #[test]
    fn as_many_bodies_match_at_one_start_as_can_hold_the_same_bytes() {
        for (bodies, most) in [
            (&["abc", "abd", "bcd"][..], 1),
            (&["ab", "abc", "abcd", "bcd"], 3),
            (&["?bc", "abc", "xbd"], 2),
            (&["ABC", "Abc", "abd"], 2),
        ] {
            let segments: Vec<Segment> = bodies.iter().map(|body| segment_written(body)).collect();
            let segments: Vec<&Segment> = segments.iter().collect();
            assert_eq!(most_matching_at_one_start(&segments), most, "{bodies:?}");
        }
    }
}
