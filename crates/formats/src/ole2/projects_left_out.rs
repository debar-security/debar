use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::GrowingRoom;
use crate::ole2::codepages::Decoding;
use crate::ole2::directory::{EntryIndex, EntryType, RawEntry, raw_entry};
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::folders::{
    COMPILED_PROJECT_STREAM, PROJECT_DIRECTORY_STREAM, is_of_a_project_itself,
};
use crate::ole2::project_text::ModuleSource;
use crate::ole2::project_text_reading::{ModuleStreams, StreamsOfAModule};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::visited::Visited;

const MAP_ENTRY_BYTES: u64 = 128;
const BYTES_COUNTED_FOR_OPENING_A_STREAM: u64 = 64;

pub enum StreamsToLookIn<'v> {
    EveryFolder,
    NoFolder,
    FoldersNotReadWhole(&'v Visited),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectTexts {
    Every,
    KeepingAscii,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Folder(usize);

pub struct ProjectsOfAFolder {
    pub folder: Folder,
    pub directories: Vec<StreamChain>,
    pub texts: ProjectTexts,
}

type ModuleGiven = (Decoding, Option<Folder>, String, u32, u16);

#[derive(Default)]
pub struct ProjectsLeftOut {
    waiting: VecDeque<(ProjectLeftOut, ProjectTexts)>,
    given: BTreeMap<ModuleGiven, Folder>,
    bytes_that_may_be_read: u64,
    streams: BTreeMap<String, BTreeSet<(Folder, StreamChain)>>,
    held: Option<GrowingRoom>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ProjectLeftOut {
    folder: Folder,
    directory: StreamChain,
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
        keeping_ascii_everywhere: bool,
        bytes_that_may_be_read: u64,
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
                StreamsToLookIn::NoFolder => false,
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
                .filter_map(|project| {
                    let texts = if not_read_whole.contains(&project.folder) {
                        Some(ProjectTexts::Every)
                    } else {
                        keeping_ascii_everywhere.then_some(ProjectTexts::KeepingAscii)
                    };
                    texts.map(|texts| (project, texts))
                })
                .collect(),
            streams,
            given: BTreeMap::new(),
            bytes_that_may_be_read,
            held: Some(names),
        })
    }

    pub fn next_folder(&mut self) -> Option<ProjectsOfAFolder> {
        let (first, texts) = self.waiting.pop_front()?;
        let mut directories = vec![first.directory];
        while let Some((project, _)) = self
            .waiting
            .pop_front_if(|(project, _)| project.folder == first.folder)
        {
            directories.push(project.directory);
        }
        Some(ProjectsOfAFolder {
            folder: first.folder,
            directories,
            texts,
        })
    }

    pub fn leave_out_a_module_of(
        &self,
        caches_in_order: &[StreamChain],
        sectors: &Sectors<'_>,
    ) -> Result<bool, InputError> {
        if caches_in_order.is_empty() {
            return Ok(false);
        }
        let mut given: BTreeMap<Folder, BTreeSet<&str>> = BTreeMap::new();
        for (folder, chain) in self
            .streams
            .get(COMPILED_PROJECT_STREAM)
            .into_iter()
            .flatten()
        {
            sectors.charge_an_entry_kept()?;
            if caches_in_order.binary_search(chain).is_ok() {
                given.insert(*folder, BTreeSet::new());
            }
        }
        for (_, within, name, _, _) in self.given.keys() {
            sectors.charge_an_entry_kept()?;
            if let Some(names) = within.and_then(|folder| given.get_mut(&folder)) {
                names.insert(name);
            }
        }
        if given.is_empty() || given.values().any(BTreeSet::is_empty) {
            return Ok(true);
        }
        for (name, places) in &self.streams {
            for (folder, chain) in places {
                sectors.charge_an_entry_kept()?;
                if chain.declared_size > 0
                    && !is_of_a_project_itself(name)
                    && given
                        .get(folder)
                        .is_some_and(|names| !names.contains(name.as_str()))
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub const fn modules_of<'p, 'o>(
        &'p mut self,
        folder: Folder,
        decoding: Decoding,
        sectors: &'p Sectors<'o>,
    ) -> ModulesOfProjectsLeftOut<'p, 'o> {
        ModulesOfProjectsLeftOut {
            projects: self,
            folder,
            decoding,
            sectors,
            a_stream_is_nowhere: false,
            a_stream_is_in_another_text: false,
        }
    }
}

pub struct ModulesOfProjectsLeftOut<'p, 'o> {
    projects: &'p mut ProjectsLeftOut,
    folder: Folder,
    decoding: Decoding,
    sectors: &'p Sectors<'o>,
    a_stream_is_nowhere: bool,
    a_stream_is_in_another_text: bool,
}

impl ModulesOfProjectsLeftOut<'_, '_> {
    pub const fn lack_a_stream(&self) -> bool {
        self.a_stream_is_nowhere || self.a_stream_is_in_another_text
    }

    fn given_before(
        &mut self,
        within: Option<Folder>,
        source: &ModuleSource,
    ) -> Result<bool, InputError> {
        let name = source.stream_name.clone();
        let bytes = u64::try_from(name.capacity()).unwrap_or(u64::MAX);
        match self.projects.given.entry((
            self.decoding,
            within,
            name,
            source.offset,
            source.codepage.0,
        )) {
            Entry::Occupied(given) => {
                self.a_stream_is_in_another_text |= *given.get() != self.folder;
                Ok(true)
            }
            Entry::Vacant(place) => {
                self.sectors.charge_an_entry_kept()?;
                let held = self.projects.held.as_mut();
                if !held.is_some_and(|held| held.grown_by(bytes.saturating_add(MAP_ENTRY_BYTES))) {
                    self.sectors.note_reading_refused();
                    return Ok(true);
                }
                place.insert(self.folder);
                Ok(false)
            }
        }
    }
}

impl ModuleStreams for ModulesOfProjectsLeftOut<'_, '_> {
    fn of(&mut self, source: &ModuleSource) -> Result<StreamsOfAModule, InputError> {
        let folder = self.folder;
        let first = (folder, StreamChain::FIRST_IN_ORDER);
        let holds_it = |(holding, _): &(Folder, StreamChain)| *holding == folder;
        let Some(everywhere) = self.projects.streams.get(&source.stream_name) else {
            self.a_stream_is_nowhere = true;
            return Ok(StreamsOfAModule::Every(Vec::new()));
        };
        let is_within = everywhere.range(first..).next().is_some_and(holds_it);
        if self.given_before(is_within.then_some(folder), source)? {
            return Ok(StreamsOfAModule::GivenBefore);
        }
        let Some(everywhere) = self.projects.streams.get(&source.stream_name) else {
            return Ok(StreamsOfAModule::GivenBefore);
        };
        let found: BTreeSet<StreamChain> = if is_within {
            everywhere
                .range(first..)
                .take_while(|stream| holds_it(stream))
                .map(|(_, chain)| *chain)
                .collect()
        } else {
            everywhere.iter().map(|(_, chain)| *chain).collect()
        };
        for _ in &found {
            self.sectors.charge_an_entry_kept()?;
        }
        Ok(StreamsOfAModule::Every(found.into_iter().collect()))
    }

    fn may_be_read(&mut self, bytes: u64) -> bool {
        let left = self
            .projects
            .bytes_that_may_be_read
            .checked_sub(bytes.max(BYTES_COUNTED_FOR_OPENING_A_STREAM));
        self.projects.bytes_that_may_be_read = left.unwrap_or(0);
        left.is_some()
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
