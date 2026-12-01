use std::collections::BTreeMap;

use debar_formats::Object;
use debar_matching::{DigestNeed, DigestsInProgress, ExecutableSection, ObjectDigests};
use debar_platform::input::InputError;

use crate::object_bytes::{ChunkUse, ObjectBytes, Reading, read_in_chunks};
use crate::report::ScanFailure;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SectionWindow {
    pub(crate) start: u32,
    pub(crate) length: u32,
}

impl SectionWindow {
    pub(crate) const fn of(section: ExecutableSection) -> Self {
        Self {
            start: section.start,
            length: section.length,
        }
    }
}

#[derive(Default)]
pub(crate) struct WindowsToHash {
    lengths_by_start: BTreeMap<u32, BTreeMap<u32, DigestNeed>>,
}

impl WindowsToHash {
    pub(crate) fn add(&mut self, window: SectionWindow, need: DigestNeed) {
        let wanted = self
            .lengths_by_start
            .entry(window.start)
            .or_default()
            .entry(window.length)
            .or_default();
        *wanted = wanted.joined_with(need);
    }

    pub(crate) fn digests(
        &self,
        object: &Object<'_>,
        most_hashed: Option<u64>,
    ) -> Result<(DigestsByWindow, Hashed), ScanFailure> {
        let mut found = BTreeMap::new();
        let mut hashed_left = most_hashed;
        for (&start, lengths) in &self.lengths_by_start {
            let ends: Vec<u32> = lengths
                .keys()
                .copied()
                .take_while(|end| hashed_left.is_none_or(|left| u64::from(*end) <= left))
                .collect();
            let Some(&longest) = ends.last() else {
                return Ok((DigestsByWindow(found), Hashed::UpToTheLimit));
            };
            let (offset, length) = (u64::from(start), u64::from(longest));
            let bytes = object
                .window(offset, length)
                .ok_or(ScanFailure::PartOutsideItsObject {
                    offset,
                    length,
                    object_length: object.length(),
                })?;
            let need = lengths
                .range(..=longest)
                .map(|(_, need)| need)
                .fold(DigestNeed::default(), |all, need| all.joined_with(*need));
            let digests = prefix_digests(&bytes, need, &ends)?;
            for (length, digests) in ends.iter().copied().zip(digests) {
                found.insert(SectionWindow { start, length }, digests);
            }
            hashed_left = hashed_left.map(|left| left.saturating_sub(length));
            if ends.len() < lengths.len() {
                return Ok((DigestsByWindow(found), Hashed::UpToTheLimit));
            }
        }
        Ok((DigestsByWindow(found), Hashed::Every))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hashed {
    Every,
    UpToTheLimit,
}

pub(crate) struct DigestsByWindow(BTreeMap<SectionWindow, ObjectDigests>);

impl DigestsByWindow {
    pub(crate) fn of(&self, window: SectionWindow) -> Option<&ObjectDigests> {
        self.0.get(&window)
    }
}

fn prefix_digests(
    bytes: &dyn ObjectBytes,
    need: DigestNeed,
    ascending_ends: &[u32],
) -> Result<Vec<ObjectDigests>, InputError> {
    let mut digesting = DigestsInProgress::new(need);
    let mut found = Vec::with_capacity(ascending_ends.len());
    let mut ends_left = ascending_ends.iter().map(|end| u64::from(*end)).peekable();
    let mut digested = 0u64;
    read_in_chunks(bytes, Reading::Again, |chunk| {
        let mut rest = chunk;
        while let Some(&end) = ends_left.peek() {
            let before_the_end =
                usize::try_from(end.saturating_sub(digested)).unwrap_or(usize::MAX);
            let Some((before, after)) = rest.split_at_checked(before_the_end) else {
                break;
            };
            digesting.update(before);
            digested = end;
            rest = after;
            found.push(digesting.clone().finish());
            ends_left.next();
        }
        digesting.update(rest);
        digested = digested.saturating_add(u64::try_from(rest.len()).unwrap_or(u64::MAX));
        ChunkUse::Continue
    })?;
    if found.len() != ascending_ends.len() {
        return Err(InputError::BeyondTheEnd {
            offset: digested,
            wanted: ascending_ends.last().map_or(0, |end| u64::from(*end)),
            length: bytes.length(),
        });
    }
    Ok(found)
}
