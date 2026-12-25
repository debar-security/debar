use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use debar_platform::input::InputError;

use crate::held_bytes::GrowingRoom;
use crate::ole2::codepages::Decoding;
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::folders::PROJECT_DIRECTORY_STREAM;
use crate::ole2::project_text::ModuleSource;
use crate::ole2::project_text_reading::{ModuleStreams, StreamsOfAModule};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::streams_by_folder::{Folder, StreamOfAFolder, streams_by_folder};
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

impl ProjectsLeftOut {
    pub fn found_in(
        sectors: &Sectors<'_>,
        directory: DirectoryInOrder,
        look_in: &StreamsToLookIn<'_>,
        keeping_ascii_everywhere: bool,
        bytes_that_may_be_read: u64,
    ) -> Result<Self, InputError> {
        let mut names = sectors.memory().growing_room();
        let Some(everywhere) = streams_by_folder(sectors, directory, &mut names)? else {
            sectors.note_reading_refused();
            return Ok(Self::default());
        };
        let mut waiting = BTreeSet::new();
        let mut streams: BTreeMap<String, BTreeSet<(Folder, StreamChain)>> = BTreeMap::new();
        let mut not_read_whole = BTreeSet::new();
        for StreamOfAFolder {
            index,
            folder,
            name,
            chain,
        } in everywhere
        {
            if match look_in {
                StreamsToLookIn::EveryFolder => true,
                StreamsToLookIn::NoFolder => false,
                StreamsToLookIn::FoldersNotReadWhole(read_whole) => !read_whole.holds(index.0),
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
