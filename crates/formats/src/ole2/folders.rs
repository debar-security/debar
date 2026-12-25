use std::collections::BTreeMap;

use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, GrowingRoom};

use crate::ole2::findings::LISTED_WORKBOOK_NAME;
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::walk::{FolderId, TOP_FOLDER};

pub const PROJECT_DIRECTORY_STREAM: &str = "dir";
pub const COMPILED_PROJECT_STREAM: &str = "_vba_project";
pub const WORD_DOCUMENT_STREAM: &str = "worddocument";
pub const PRESENTATION_STREAM: &str = "powerpoint document";
pub const PACKAGE_STREAM: &str = "_1_ole10native";
const MAP_ENTRY_BYTES: u64 = 64;

#[derive(Debug, Clone)]
struct StoredStream {
    chain: StreamChain,
    name: Option<String>,
    ordinal: u32,
}

enum Item {
    Stream(StoredStream),
    Folder(FolderId),
}

pub struct Folders {
    items: ChargedList<ChargedList<Item>>,
    ordinals: BTreeMap<Option<String>, u32>,
    names: GrowingRoom,
    memory: BoundedMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderOutput {
    Stream(StreamChain),
    CompiledProject {
        project: StreamChain,
        folder: FolderId,
    },
    WordDocument(StreamChain),
    ProjectText {
        dir: StreamChain,
        folder: FolderId,
    },
    Workbook(StreamChain),
    Presentation(StreamChain),
    Package(StreamChain),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderSteps {
    pub projects_are_read: bool,
    pub workbooks_are_listed: bool,
    pub streams_are_scanned: bool,
}

impl Folders {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            items: ChargedList::within(memory),
            ordinals: BTreeMap::new(),
            names: memory.growing_room(),
            memory: memory.clone(),
        }
    }

    #[must_use]
    pub fn stream_added(
        &mut self,
        folder: FolderId,
        chain: StreamChain,
        name: Option<String>,
    ) -> bool {
        let name_bytes = u64::try_from(name.as_ref().map_or(0, String::capacity))
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        if !(self.room_for_one_more_in(folder)
            && self
                .names
                .grown_by(MAP_ENTRY_BYTES.saturating_add(name_bytes)))
        {
            return false;
        }
        let ordinal = self
            .ordinals
            .get(&name)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let stored = StoredStream {
            chain,
            name: name.clone(),
            ordinal,
        };
        if !self.items_kept_in(folder, Item::Stream(stored)) {
            return false;
        }
        self.ordinals.insert(name, ordinal);
        true
    }

    #[must_use]
    pub fn folder_added(&mut self, folder: FolderId, inner: FolderId) -> bool {
        self.grown_to(inner) && self.items_kept_in(folder, Item::Folder(inner))
    }

    fn room_for_one_more_in(&mut self, folder: FolderId) -> bool {
        self.grown_to(folder)
            && self
                .items
                .get_mut(folder.0)
                .is_some_and(ChargedList::room_for_one_more)
    }

    fn items_kept_in(&mut self, folder: FolderId, item: Item) -> bool {
        self.grown_to(folder)
            && self
                .items
                .get_mut(folder.0)
                .is_some_and(|items| items.pushed(item))
    }

    fn grown_to(&mut self, folder: FolderId) -> bool {
        while self.items.len() <= folder.0 {
            if !self.items.pushed(ChargedList::within(&self.memory)) {
                return false;
            }
        }
        true
    }

    pub fn scan_order(self, steps: FolderSteps) -> FolderScan {
        let in_name_order = steps
            .projects_are_read
            .then(|| self.streams_in_name_order())
            .flatten();
        let word_documents = steps
            .projects_are_read
            .then(|| self.word_documents_from_shortest())
            .flatten();
        FolderScan {
            folders: self,
            steps,
            tasks: vec![Task::Process(TOP_FOLDER)],
            in_name_order,
            word_documents,
        }
    }

    fn word_documents_from_shortest(&self) -> Option<ChargedList<StreamChain>> {
        let mut documents = ChargedList::within(&self.memory);
        for folder in (0..self.items.len()).map(FolderId) {
            for chain in FolderScan::named_among(self.items_of(folder), WORD_DOCUMENT_STREAM) {
                if !documents.pushed(chain) {
                    return None;
                }
            }
        }
        documents.sort_unstable();
        documents.join_neighbours(|before, next| before == next);
        Some(documents)
    }

    fn streams_in_name_order(&self) -> Option<ChargedList<(FolderId, usize)>> {
        let mut streams = ChargedList::within(&self.memory);
        for folder in (0..self.items.len()).map(FolderId) {
            for (item, held) in self.items_of(folder).iter().enumerate() {
                if matches!(held, Item::Stream(_)) && !streams.pushed((folder, item)) {
                    return None;
                }
            }
        }
        streams.sort_by_key(|stream| self.place_of(*stream));
        Some(streams)
    }

    fn place_of(&self, (folder, item): (FolderId, usize)) -> (usize, Option<&str>) {
        let name = match self.items_of(folder).get(item) {
            Some(Item::Stream(stream)) => stream.name.as_deref(),
            Some(Item::Folder(_)) | None => None,
        };
        (folder.0, name)
    }

    fn items_of(&self, folder: FolderId) -> &[Item] {
        self.items
            .as_slice()
            .get(folder.0)
            .map_or(&[], ChargedList::as_slice)
    }

    fn subfolders(&self, folder: FolderId) -> Vec<FolderId> {
        self.items_of(folder)
            .iter()
            .filter_map(|item| match item {
                Item::Folder(inner) => Some(*inner),
                Item::Stream(_) => None,
            })
            .collect()
    }

    fn project_directories_below(&self, folder: FolderId) -> Vec<(u32, StreamChain, FolderId)> {
        let mut found = Vec::new();
        let mut pending = vec![folder];
        while let Some(current) = pending.pop() {
            for item in self.items_of(current) {
                match item {
                    Item::Stream(stream)
                        if stream.name.as_deref() == Some(PROJECT_DIRECTORY_STREAM) =>
                    {
                        found.push((stream.ordinal, stream.chain, current));
                    }
                    Item::Stream(_) => {}
                    Item::Folder(inner) => pending.push(*inner),
                }
            }
        }
        found.sort_by_key(|(ordinal, _, _)| *ordinal);
        found
    }
}

enum Task {
    Process(FolderId),
    CompiledProject {
        project: StreamChain,
        folder: FolderId,
    },
    WordDocument(StreamChain),
    Projects(FolderId),
    Project {
        dir: StreamChain,
        folder: FolderId,
    },
    Workbooks(FolderId),
    Workbook(StreamChain),
    Presentation(StreamChain),
    Package(StreamChain),
    Scan {
        folder: FolderId,
        item: usize,
    },
}

pub struct FolderScan {
    folders: Folders,
    steps: FolderSteps,
    tasks: Vec<Task>,
    in_name_order: Option<ChargedList<(FolderId, usize)>>,
    word_documents: Option<ChargedList<StreamChain>>,
}

impl FolderScan {
    pub fn a_stream_is_named(&self, name: &str) -> bool {
        self.folders.ordinals.contains_key(&Some(name.to_owned()))
    }

    pub fn streams_named(&self, folder: FolderId, name: &str) -> Vec<StreamChain> {
        let items = self.folders.items_of(folder);
        let Some(in_name_order) = &self.in_name_order else {
            return Self::named_among(items, name);
        };
        let wanted = (folder.0, Some(name));
        let streams = in_name_order.as_slice();
        let first = streams.partition_point(|stream| self.folders.place_of(*stream) < wanted);
        let named = streams
            .get(first..)
            .unwrap_or_default()
            .iter()
            .take_while(|stream| self.folders.place_of(**stream) == wanted)
            .filter_map(|(_, item)| items.get(*item));
        Self::named_among(named, name)
    }

    pub fn longest_word_document_from(
        &self,
        document: StreamChain,
        mini_stream_cutoff: u32,
    ) -> StreamChain {
        let from_shortest = self
            .word_documents
            .as_ref()
            .map_or(&[][..], ChargedList::as_slice);
        let after_those_that_share_its_sectors = from_shortest.partition_point(|other| {
            other.start < document.start
                || other.start == document.start
                    && (document.declared_size >= mini_stream_cutoff
                        || other.declared_size < mini_stream_cutoff)
        });
        after_those_that_share_its_sectors
            .checked_sub(1)
            .and_then(|longest| from_shortest.get(longest))
            .copied()
            .unwrap_or(document)
    }

    fn named_among<'i>(items: impl IntoIterator<Item = &'i Item>, name: &str) -> Vec<StreamChain> {
        items
            .into_iter()
            .filter_map(|item| match item {
                Item::Stream(stream) if stream.name.as_deref() == Some(name) => Some(stream.chain),
                Item::Stream(_) | Item::Folder(_) => None,
            })
            .collect()
    }
}

impl Iterator for FolderScan {
    type Item = FolderOutput;

    fn next(&mut self) -> Option<FolderOutput> {
        while let Some(task) = self.tasks.pop() {
            match task {
                Task::Process(folder) => {
                    let subfolders = self.folders.subfolders(folder);
                    self.tasks
                        .extend(subfolders.into_iter().rev().map(Task::Process));
                    if self.steps.streams_are_scanned {
                        self.tasks.push(Task::Scan { folder, item: 0 });
                    }
                    if self.steps.workbooks_are_listed {
                        self.tasks.push(Task::Workbooks(folder));
                    }
                    if self.steps.projects_are_read {
                        self.tasks.push(Task::Projects(folder));
                        let documents = self.streams_named(folder, WORD_DOCUMENT_STREAM);
                        self.tasks
                            .extend(documents.into_iter().map(Task::WordDocument));
                        let presentations = self.streams_named(folder, PRESENTATION_STREAM);
                        self.tasks
                            .extend(presentations.into_iter().map(Task::Presentation));
                        let projects = self.streams_named(folder, COMPILED_PROJECT_STREAM);
                        self.tasks.extend(
                            projects
                                .into_iter()
                                .map(|project| Task::CompiledProject { project, folder }),
                        );
                    }
                    let packages = self.streams_named(folder, PACKAGE_STREAM);
                    self.tasks.extend(packages.into_iter().map(Task::Package));
                }
                Task::CompiledProject { project, folder } => {
                    return Some(FolderOutput::CompiledProject { project, folder });
                }
                Task::WordDocument(chain) => return Some(FolderOutput::WordDocument(chain)),
                Task::Projects(folder) => {
                    let directories = self.folders.project_directories_below(folder);
                    self.tasks.extend(
                        directories
                            .into_iter()
                            .map(|(_, dir, folder)| Task::Project { dir, folder }),
                    );
                }
                Task::Project { dir, folder } => {
                    return Some(FolderOutput::ProjectText { dir, folder });
                }
                Task::Workbooks(folder) => {
                    let workbooks = self.streams_named(folder, LISTED_WORKBOOK_NAME);
                    self.tasks.extend(workbooks.into_iter().map(Task::Workbook));
                }
                Task::Workbook(chain) => return Some(FolderOutput::Workbook(chain)),
                Task::Package(chain) => return Some(FolderOutput::Package(chain)),
                Task::Presentation(chain) => return Some(FolderOutput::Presentation(chain)),
                Task::Scan { folder, item } => {
                    let Some(found) = self.folders.items_of(folder).get(item) else {
                        continue;
                    };
                    self.tasks.push(Task::Scan {
                        folder,
                        item: item.saturating_add(1),
                    });
                    match found {
                        Item::Stream(stream) => return Some(FolderOutput::Stream(stream.chain)),
                        Item::Folder(inner) => self.tasks.push(Task::Scan {
                            folder: *inner,
                            item: 0,
                        }),
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const CHAIN: StreamChain = StreamChain {
        start: 0,
        declared_size: 0,
    };

    fn named() -> String {
        "a stream named in full".to_owned()
    }

    #[test]
    fn a_stream_kept_on_a_second_attempt_is_charged_once() {
        let first_time = BoundedMemory::bounded_by(None);
        let mut folders = Folders::within(&first_time);
        assert!(folders.stream_added(TOP_FOLDER, CHAIN, Some(named())));
        let whole_charge = first_time.held();
        let name_charge = MAP_ENTRY_BYTES + 2 * u64::try_from(named().capacity()).unwrap();

        let memory = BoundedMemory::bounded_by(Some(whole_charge));
        let mut folders = Folders::within(&memory);
        let held_elsewhere = memory.room_for(whole_charge - name_charge).unwrap();
        assert!(!folders.stream_added(TOP_FOLDER, CHAIN, Some(named())));
        drop(held_elsewhere);

        assert!(folders.stream_added(TOP_FOLDER, CHAIN, Some(named())));
        assert_eq!(memory.held(), whole_charge);
    }
}
