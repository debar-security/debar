use std::collections::BTreeMap;
use std::num::NonZeroU32;

use debar_formats::Object;
use debar_matching::{DigestNeed, DigestsInProgress, ExecutableSection, ObjectDigests, WorkMeter};
use debar_platform::input::InputError;

use crate::object_bytes::{ChunkUse, ObjectBytes, ReadThrough, Reading, read_in_chunks};
use crate::report::ScanFailure;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SectionWindow {
    start: u32,
    length: NonZeroU32,
}

impl SectionWindow {
    pub(crate) fn of(section: ExecutableSection) -> Option<Self> {
        Some(Self {
            start: section.start,
            length: NonZeroU32::new(section.length)?,
        })
    }
}

#[derive(Default)]
pub(crate) struct WindowsToHash {
    lengths_by_start: BTreeMap<u32, BTreeMap<NonZeroU32, DigestNeed>>,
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

    pub(crate) fn digests(&self, object: &Object<'_>) -> Result<HashedWindows, ScanFailure> {
        let selected: Vec<SelectedStart> = self
            .lengths_by_start
            .iter()
            .map(|(&start, lengths)| SelectedStart {
                start,
                ascending_lengths: lengths.keys().copied().collect(),
                need: lengths
                    .values()
                    .fold(DigestNeed::default(), |all, need| all.joined_with(*need)),
            })
            .collect();
        digests_in_one_pass(object, &selected)
    }
}

struct SelectedStart {
    start: u32,
    ascending_lengths: Vec<NonZeroU32>,
    need: DigestNeed,
}

impl SelectedStart {
    fn end(&self) -> u64 {
        self.ascending_lengths
            .last()
            .map_or(u64::from(self.start), |longest| {
                u64::from(self.start).saturating_add(u64::from(longest.get()))
            })
    }
}

struct OpenStart<'s> {
    selected: &'s SelectedStart,
    digesting: DigestsInProgress,
    digested_to: u64,
    lengths_left: std::slice::Iter<'s, NonZeroU32>,
    next_length: Option<NonZeroU32>,
}

impl<'s> OpenStart<'s> {
    fn new(selected: &'s SelectedStart, work: WorkMeter) -> Self {
        let mut lengths_left = selected.ascending_lengths.iter();
        let next_length = lengths_left.next().copied();
        Self {
            selected,
            digesting: DigestsInProgress::new(selected.need, work),
            digested_to: u64::from(selected.start),
            lengths_left,
            next_length,
        }
    }

    fn feed(
        &mut self,
        chunk: &[u8],
        chunk_at: u64,
        found: &mut BTreeMap<SectionWindow, ObjectDigests>,
    ) -> Result<(), InputError> {
        let start = self.selected.start;
        let chunk_end = chunk_at.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        while let Some(length) = self.next_length {
            let end = u64::from(start).saturating_add(u64::from(length.get()));
            let stop = end.min(chunk_end);
            let within_the_chunk = usize::try_from(self.digested_to.saturating_sub(chunk_at))
                .ok()
                .zip(usize::try_from(stop.saturating_sub(chunk_at)).ok())
                .and_then(|(from, to)| chunk.get(from..to))
                .ok_or(InputError::BeyondTheEnd {
                    offset: self.digested_to,
                    wanted: stop.saturating_sub(self.digested_to),
                    length: chunk_end,
                })?;
            self.digesting.update(within_the_chunk);
            self.digested_to = stop;
            if stop < end {
                return Ok(());
            }
            found.insert(
                SectionWindow { start, length },
                self.digesting.clone().finish(),
            );
            self.next_length = self.lengths_left.next().copied();
        }
        Ok(())
    }
}

fn digests_in_one_pass(
    object: &Object<'_>,
    ascending_starts: &[SelectedStart],
) -> Result<HashedWindows, ScanFailure> {
    let mut found = BTreeMap::new();
    let Some(first) = ascending_starts.first() else {
        return Ok(HashedWindows {
            digests: DigestsByWindow(found),
            hashed: Hashed::Every,
        });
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
    let mut failed = None;
    let work = object.work();
    let read = read_in_chunks(&bytes, Reading::Again, |chunk| {
        let chunk_end = chunk_at.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        while let Some(selected) = waiting.next_if(|selected| u64::from(selected.start) < chunk_end)
        {
            open.push(OpenStart::new(selected, work.clone()));
        }
        for start in &mut open {
            if let Err(error) = start.feed(chunk, chunk_at, &mut found) {
                failed = Some(error);
                return ChunkUse::Stop;
            }
        }
        open.retain(|start| start.next_length.is_some());
        chunk_at = chunk_end;
        if work.ran_out() {
            return ChunkUse::Stop;
        }
        ChunkUse::Continue
    });
    if let Some(error) = failed {
        return Err(ScanFailure::Input(error));
    }
    match read {
        Err(InputError::WorkSpent) | Ok(ReadThrough::StoppedAt(_)) => {
            return Ok(HashedWindows {
                digests: DigestsByWindow(found),
                hashed: Hashed::UntilTheWorkRanOut,
            });
        }
        Err(error) => return Err(ScanFailure::Input(error)),
        Ok(ReadThrough::ToTheEnd) => {}
    }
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
    Ok(HashedWindows {
        digests: DigestsByWindow(found),
        hashed: Hashed::Every,
    })
}

pub(crate) struct HashedWindows {
    pub(crate) digests: DigestsByWindow,
    pub(crate) hashed: Hashed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hashed {
    Every,
    UntilTheWorkRanOut,
}

pub(crate) struct DigestsByWindow(BTreeMap<SectionWindow, ObjectDigests>);

impl DigestsByWindow {
    pub(crate) fn of(&self, window: SectionWindow) -> Option<&ObjectDigests> {
        self.0.get(&window)
    }
}
