use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::logical_group::LogicalSignatureId;
use crate::model::{
    MACRO_GROUPS, MacroGroup, MacroSubsignature, MaskedByte, Pattern, PatternElement, Subsignature,
};
use crate::pattern_group::PatternSignatureId;

const LONGEST_MEETING_RUN: usize = 3;
const THE_ONLY_PART: u32 = 0;
const FIRST_OF_SEVERAL_PARTS: u32 = 1;
const SHORTEST_MEETING_RUN: usize = 2;
const BYTE_WITHOUT_ITS_CASE: u8 = !0x20;
const HELD_FOR_A_WINDOW_AND_THE_NEXT: u64 = 2;

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct Header {
    macros: U32,
    meetings: U32,
    longest_part: U32,
    window_overlap: U32,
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
struct MeetingEntry {
    pattern: U32,
    offset: U32,
    length: U32,
    part: U32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MeetingRun {
    pub offset: u32,
    pub length: u32,
    pub part: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroRecord {
    pub signature: LogicalSignatureId,
    pub index: u16,
    pub subsignature: MacroSubsignature,
}

#[derive(Debug, Clone, Default)]
pub struct PendingMacros {
    pub macros: Vec<MacroRecord>,
    pub meetings: Vec<(PatternSignatureId, MeetingRun)>,
    pub longest_part: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacrosMalformed {
    Layout,
    UnknownGroup(u8),
}

impl PendingMacros {
    pub(crate) fn record(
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
}

struct Place {
    offset: u32,
    plain: Option<u8>,
}

fn breaks_a_pattern(element: &PatternElement) -> bool {
    matches!(
        element,
        PatternElement::PartBreak { .. } | PatternElement::Gap { maximum: None, .. }
    )
}

fn places_of(part: &[PatternElement]) -> Vec<Place> {
    let mut offset: u32 = 0;
    let mut places = Vec::with_capacity(part.len());
    for element in part {
        let (plain, width) = match element {
            PatternElement::Byte(byte) => (byte_of_either_case(*byte), 1),
            PatternElement::OneOf(_) => (None, 1),
            PatternElement::Gap { minimum, .. } | PatternElement::PartBreak { minimum, .. } => {
                (None, *minimum)
            }
            PatternElement::Choice(choices) => (
                None,
                choices
                    .iter()
                    .map(|choice| u32::try_from(choice.len()).unwrap_or(u32::MAX))
                    .min()
                    .unwrap_or(0),
            ),
            PatternElement::NoneOf { width, .. } => (None, *width),
            PatternElement::PrecededBy(_) | PatternElement::FollowedBy(_) => continue,
        };
        places.push(Place { offset, plain });
        offset = offset.saturating_add(width);
    }
    places
}

fn plain_bytes_from(places: &[Place], first: usize) -> impl Iterator<Item = u8> {
    places
        .iter()
        .skip(first)
        .take(LONGEST_MEETING_RUN)
        .map_while(|place| place.plain)
}

fn begins_with_two_zeroes(places: &[Place], first: usize) -> bool {
    plain_bytes_from(places, first)
        .take(SHORTEST_MEETING_RUN)
        .all(|byte| byte == 0)
}

fn run_met_first(elements: &[PatternElement], part: u32) -> MeetingRun {
    let places = places_of(elements);
    let length_at = |first: usize| plain_bytes_from(&places, first).count();
    let at = |first: usize| MeetingRun {
        offset: places.get(first).map_or(0, |place| place.offset),
        length: u32::try_from(length_at(first)).unwrap_or(u32::MAX),
        part,
    };
    let whole = LONGEST_MEETING_RUN.min(places.len());
    if length_at(0) == whole && plain_bytes_from(&places, 0).any(|byte| byte != 0) {
        return at(0);
    }
    let last = places.len().saturating_sub(SHORTEST_MEETING_RUN);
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
        if begins_with_two_zeroes(&places, from) {
            continue;
        }
        if longest >= LONGEST_MEETING_RUN {
            return at(from);
        }
        if longest >= SHORTEST_MEETING_RUN
            && first_longest_with_more_than_zeroes.is_none_or(|(held, _)| longest > held)
        {
            first_longest_with_more_than_zeroes = Some((longest, from));
        }
    }
    match (latest_longest, first_longest_with_more_than_zeroes) {
        (Some((_, latest)), Some((_, held))) if begins_with_two_zeroes(&places, latest) => at(held),
        (Some((_, latest)), _) => at(latest),
        (None, _) => at(0),
    }
}

fn byte_of_either_case(byte: MaskedByte) -> Option<u8> {
    (byte.is_exact() || byte.mask == BYTE_WITHOUT_ITS_CASE).then_some(byte.value)
}

#[derive(Clone, Copy)]
pub struct MacroSubsignatures<'m> {
    header: &'m Header,
    macros: &'m [MacroEntry],
    meetings: &'m [MeetingEntry],
}

impl MeetingRun {
    #[must_use]
    pub fn of_the_first_part(pattern: &Pattern) -> Self {
        let mut parts = pattern.elements.split(breaks_a_pattern);
        let first = parts.next().unwrap_or_default();
        let part = if parts.next().is_some() {
            FIRST_OF_SEVERAL_PARTS
        } else {
            THE_ONLY_PART
        };
        run_met_first(first, part)
    }

    #[must_use]
    pub fn of_the_last_part(pattern: &Pattern) -> Self {
        let last = pattern
            .elements
            .rsplit(breaks_a_pattern)
            .next()
            .unwrap_or_default();
        let breaks = pattern
            .elements
            .iter()
            .filter(|element| breaks_a_pattern(element))
            .count();
        let part = match u32::try_from(breaks).unwrap_or(u32::MAX) {
            0 => THE_ONLY_PART,
            breaks => breaks.saturating_add(FIRST_OF_SEVERAL_PARTS),
        };
        run_met_first(last, part)
    }
}

pub fn build(
    mut pending: PendingMacros,
    window_overlap: u32,
) -> Result<Vec<u8>, std::num::TryFromIntError> {
    pending
        .macros
        .sort_by_key(|record| (record.signature, record.index));
    pending.meetings.sort_unstable();
    let header = Header {
        macros: U32::new(u32::try_from(pending.macros.len())?),
        meetings: U32::new(u32::try_from(pending.meetings.len())?),
        longest_part: U32::new(pending.longest_part),
        window_overlap: U32::new(window_overlap),
    };
    let mut bytes = header.as_bytes().to_vec();
    for record in &pending.macros {
        bytes.extend_from_slice(
            MacroEntry {
                logical: U32::new(record.signature.0),
                index: U16::new(record.index),
                group: record.subsignature.group.number(),
                reserved: 0,
                minimum: U16::new(record.subsignature.minimum),
                maximum: U16::new(record.subsignature.maximum),
            }
            .as_bytes(),
        );
    }
    for (pattern, run) in &pending.meetings {
        bytes.extend_from_slice(
            MeetingEntry {
                pattern: U32::new(pattern.0),
                offset: U32::new(run.offset),
                length: U32::new(run.length),
                part: U32::new(run.part),
            }
            .as_bytes(),
        );
    }
    Ok(bytes)
}

impl<'m> MacroSubsignatures<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, MacrosMalformed> {
        let malformed = MacrosMalformed::Layout;
        let (header, rest) = Header::ref_from_prefix(bytes).map_err(|_| malformed)?;
        let count = |count: U32| usize::try_from(count.get()).map_err(|_| malformed);
        let (macros, rest) =
            <[MacroEntry]>::ref_from_prefix_with_elems(rest, count(header.macros)?)
                .map_err(|_| malformed)?;
        let meetings = <[MeetingEntry]>::ref_from_bytes_with_elems(rest, count(header.meetings)?)
            .map_err(|_| malformed)?;
        if let Some(entry) = macros.iter().find(|entry| entry.group >= MACRO_GROUPS) {
            return Err(MacrosMalformed::UnknownGroup(entry.group));
        }
        Ok(Self {
            header,
            macros,
            meetings,
        })
    }

    #[must_use]
    pub fn macro_count(&self) -> usize {
        self.macros.len()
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

    #[must_use]
    pub fn meeting_run_of(&self, pattern: PatternSignatureId) -> Option<MeetingRun> {
        let at = self
            .meetings
            .binary_search_by_key(&pattern.0, |entry| entry.pattern.get())
            .ok()?;
        self.meetings.get(at).map(|entry| MeetingRun {
            offset: entry.offset.get(),
            length: entry.length.get(),
            part: entry.part.get(),
        })
    }

    #[must_use]
    pub fn longest_part(&self) -> u32 {
        self.header.longest_part.get()
    }

    #[must_use]
    pub fn matches_held_at_most(&self) -> u64 {
        let around_a_window_edge = u64::from(self.header.longest_part.get())
            .saturating_mul(2)
            .saturating_add(u64::from(self.header.window_overlap.get()));
        u64::try_from(self.meetings.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(around_a_window_edge)
            .saturating_mul(HELD_FOR_A_WINDOW_AND_THE_NEXT)
    }
}
