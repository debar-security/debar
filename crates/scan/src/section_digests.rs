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
        let (selected, how_far) = self.within(most_hashed);
        let found = digests_in_one_pass(object, &selected)?;
        Ok((DigestsByWindow(found), how_far))
    }

    fn within(&self, most_hashed: Option<u64>) -> (Vec<SelectedStart>, Hashed) {
        let mut selected = Vec::new();
        let mut hashed_left = most_hashed;
        for (&start, lengths) in &self.lengths_by_start {
            let fitting: Vec<u32> = lengths
                .keys()
                .copied()
                .take_while(|length| hashed_left.is_none_or(|left| u64::from(*length) <= left))
                .collect();
            let Some(&longest) = fitting.last() else {
                return (selected, Hashed::UpToTheLimit);
            };
            let need = lengths
                .range(..=longest)
                .map(|(_, need)| need)
                .fold(DigestNeed::default(), |all, need| all.joined_with(*need));
            hashed_left = hashed_left.map(|left| left.saturating_sub(u64::from(longest)));
            let cut_short = fitting.len() < lengths.len();
            selected.push(SelectedStart {
                start,
                ascending_lengths: fitting,
                need,
            });
            if cut_short {
                return (selected, Hashed::UpToTheLimit);
            }
        }
        (selected, Hashed::Every)
    }
}

struct SelectedStart {
    start: u32,
    ascending_lengths: Vec<u32>,
    need: DigestNeed,
}

impl SelectedStart {
    fn end(&self) -> u64 {
        self.ascending_lengths
            .last()
            .map_or(u64::from(self.start), |longest| {
                u64::from(self.start).saturating_add(u64::from(*longest))
            })
    }
}

struct OpenStart<'s> {
    selected: &'s SelectedStart,
    digesting: DigestsInProgress,
    digested_to: u64,
    lengths_left: std::slice::Iter<'s, u32>,
    next_end: Option<u64>,
}

impl<'s> OpenStart<'s> {
    fn new(selected: &'s SelectedStart) -> Self {
        let mut lengths_left = selected.ascending_lengths.iter();
        let next_end = lengths_left
            .next()
            .map(|length| u64::from(selected.start).saturating_add(u64::from(*length)));
        Self {
            selected,
            digesting: DigestsInProgress::new(selected.need),
            digested_to: u64::from(selected.start),
            lengths_left,
            next_end,
        }
    }

    fn feed(
        &mut self,
        chunk: &[u8],
        chunk_at: u64,
        found: &mut BTreeMap<SectionWindow, ObjectDigests>,
    ) {
        let chunk_end = chunk_at.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        while let Some(end) = self.next_end {
            let stop = end.min(chunk_end);
            let from = usize::try_from(self.digested_to.saturating_sub(chunk_at)).unwrap_or(0);
            let to = usize::try_from(stop.saturating_sub(chunk_at)).unwrap_or(0);
            self.digesting
                .update(chunk.get(from..to).unwrap_or_default());
            self.digested_to = stop;
            if stop < end {
                return;
            }
            let start = self.selected.start;
            let length = u32::try_from(end.saturating_sub(u64::from(start))).unwrap_or(u32::MAX);
            found.insert(
                SectionWindow { start, length },
                self.digesting.clone().finish(),
            );
            self.next_end = self
                .lengths_left
                .next()
                .map(|length| u64::from(start).saturating_add(u64::from(*length)));
        }
    }
}

fn digests_in_one_pass(
    object: &Object<'_>,
    ascending_starts: &[SelectedStart],
) -> Result<BTreeMap<SectionWindow, ObjectDigests>, ScanFailure> {
    let mut found = BTreeMap::new();
    let Some(first) = ascending_starts.first() else {
        return Ok(found);
    };
    let from = u64::from(first.start);
    let to = ascending_starts
        .iter()
        .map(SelectedStart::end)
        .max()
        .unwrap_or(from);
    let length = to.saturating_sub(from);
    let bytes = object
        .window(from, length)
        .ok_or(ScanFailure::PartOutsideItsObject {
            offset: from,
            length,
            object_length: object.length(),
        })?;
    let mut waiting = ascending_starts.iter().peekable();
    let mut open: Vec<OpenStart<'_>> = Vec::new();
    let mut chunk_at = from;
    read_in_chunks(&bytes, Reading::Again, |chunk| {
        let chunk_end = chunk_at.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        while let Some(selected) = waiting.next_if(|selected| u64::from(selected.start) < chunk_end)
        {
            open.push(OpenStart::new(selected));
        }
        for start in &mut open {
            start.feed(chunk, chunk_at, &mut found);
        }
        open.retain(|start| start.next_end.is_some());
        chunk_at = chunk_end;
        ChunkUse::Continue
    })?;
    let windows: usize = ascending_starts
        .iter()
        .map(|selected| selected.ascending_lengths.len())
        .sum();
    if found.len() != windows {
        return Err(ScanFailure::Input(InputError::BeyondTheEnd {
            offset: chunk_at,
            wanted: to,
            length: object.length(),
        }));
    }
    Ok(found)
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
