use std::collections::{BTreeMap, BTreeSet, VecDeque};

use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::GrowingRoom;
use crate::ole2::directory::{EntryIndex, EntryType, RawEntry, raw_entry};
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::folders::PROJECT_DIRECTORY_STREAM;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::visited::Visited;

const MAP_ENTRY_BYTES: u64 = 128;

pub enum StreamsToLookIn<'v> {
    EveryFolder,
    FoldersNotReadWhole(&'v Visited),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Folder(usize);

#[derive(Default)]
pub struct ProjectsLeftOut {
    waiting: VecDeque<ProjectLeftOut>,
    streams: BTreeMap<String, BTreeSet<(Folder, StreamChain)>>,
    _held: Option<GrowingRoom>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectLeftOut {
    pub folder: Folder,
    pub directory: StreamChain,
}

#[derive(Default)]
struct KeptEntry {
    siblings: [Option<EntryIndex>; 2],
    stream: Option<(String, StreamChain)>,
}

impl KeptEntry {
    fn of(raw: &RawEntry, index: EntryIndex) -> Self {
        if raw.is_unused() {
            return Self::default();
        }
        let entry = raw.entry(index);
        Self {
            siblings: [entry.left, entry.right],
            stream: raw
                .whole_name()
                .filter(|_| entry.entry_type == EntryType::Stream)
                .map(|name| (name, entry.chain)),
        }
    }

    fn bytes_kept_of_its_name(&self) -> u64 {
        let name = self.stream.as_ref().map_or(0, |(name, _)| name.capacity());
        u64::try_from(name)
            .unwrap_or(u64::MAX)
            .saturating_mul(2)
            .saturating_add(MAP_ENTRY_BYTES)
    }
}

struct EntriesJoined(ChargedList<usize>);

impl EntriesJoined {
    fn folder_of(&mut self, entry: usize) -> usize {
        let mut at = entry;
        while let Some(&joined_to) = self.0.as_slice().get(at)
            && joined_to != at
        {
            let further = self
                .0
                .as_slice()
                .get(joined_to)
                .copied()
                .unwrap_or(joined_to);
            if let Some(shortened) = self.0.get_mut(at) {
                *shortened = further;
            }
            at = further;
        }
        at
    }

    fn join(&mut self, one: usize, other: usize) {
        let (one, other) = (self.folder_of(one), self.folder_of(other));
        if let Some(joined) = self.0.get_mut(one.max(other)) {
            *joined = one.min(other);
        }
    }
}

impl ProjectsLeftOut {
    pub fn found_in(
        sectors: &Sectors<'_>,
        directory: DirectoryInOrder,
        look_in: &StreamsToLookIn<'_>,
    ) -> Result<Self, InputError> {
        let mut names = sectors.memory().growing_room();
        let kept = kept_entries(sectors, directory, &mut names)?;
        let Some((entries, mut folders)) = kept.and_then(|entries| {
            let folders = joined_by_their_siblings(sectors, &entries)?;
            Some((entries, folders))
        }) else {
            sectors.note_reading_refused();
            return Ok(Self::default());
        };
        let mut waiting = BTreeSet::new();
        let mut streams: BTreeMap<String, BTreeSet<(Folder, StreamChain)>> = BTreeMap::new();
        let mut not_read_whole = BTreeSet::new();
        for ((index, entry), place) in (0..).zip(entries.into_items()).zip(0usize..) {
            let Some((name, chain)) = entry.stream else {
                continue;
            };
            let folder = Folder(folders.folder_of(place));
            if match look_in {
                StreamsToLookIn::EveryFolder => true,
                StreamsToLookIn::FoldersNotReadWhole(read_whole) => !read_whole.holds(index),
            } {
                not_read_whole.insert(folder);
            }
            if name == PROJECT_DIRECTORY_STREAM {
                waiting.insert(ProjectLeftOut {
                    folder,
                    directory: chain,
                });
            }
            streams.entry(name).or_default().insert((folder, chain));
        }
        Ok(Self {
            waiting: waiting
                .into_iter()
                .filter(|project| not_read_whole.contains(&project.folder))
                .collect(),
            streams,
            _held: Some(names),
        })
    }

    pub fn next_project(&mut self) -> Option<ProjectLeftOut> {
        self.waiting.pop_front()
    }

    pub fn streams_named(
        &self,
        sectors: &Sectors<'_>,
        folder: Folder,
        name: &str,
    ) -> Result<Vec<StreamChain>, InputError> {
        let Some(everywhere) = self.streams.get(name) else {
            return Ok(Vec::new());
        };
        let within: Vec<StreamChain> = everywhere
            .range((folder, StreamChain::FIRST_IN_ORDER)..)
            .take_while(|(holding, _)| *holding == folder)
            .map(|(_, chain)| *chain)
            .collect();
        let found = if within.is_empty() {
            let anywhere: BTreeSet<StreamChain> =
                everywhere.iter().map(|(_, chain)| *chain).collect();
            anywhere.into_iter().collect()
        } else {
            within
        };
        for _ in &found {
            sectors.charge_an_entry_kept()?;
        }
        Ok(found)
    }
}

fn kept_entries(
    sectors: &Sectors<'_>,
    mut directory: DirectoryInOrder,
    names: &mut GrowingRoom,
) -> Result<Option<ChargedList<KeptEntry>>, InputError> {
    let mut entries = ChargedList::within(sectors.memory());
    while let Some(place) = directory.next_place(sectors)? {
        sectors.charge_an_entry_kept()?;
        let entry = raw_entry(sectors, place.sector, place.slot)?
            .map_or_else(KeptEntry::default, |raw| KeptEntry::of(&raw, place.index));
        if !(names.grown_by(entry.bytes_kept_of_its_name()) && entries.pushed(entry)) {
            return Ok(None);
        }
    }
    Ok(Some(entries))
}

fn joined_by_their_siblings(
    sectors: &Sectors<'_>,
    entries: &ChargedList<KeptEntry>,
) -> Option<EntriesJoined> {
    let mut joined = EntriesJoined(ChargedList::within(sectors.memory()));
    for entry in 0..entries.len() {
        if !joined.0.pushed(entry) {
            return None;
        }
    }
    for (place, entry) in entries.as_slice().iter().enumerate().skip(1) {
        for EntryIndex(sibling) in entry.siblings.into_iter().flatten() {
            if let Ok(sibling) = usize::try_from(sibling)
                && sibling > 0
                && sibling < entries.len()
            {
                joined.join(place, sibling);
            }
        }
    }
    Some(joined)
}
