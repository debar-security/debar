use std::collections::BTreeMap;
use std::ops::Range;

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
const COMPILED_CODE_STREAMS: &str = "__srp_";
const MAP_ENTRY_BYTES: u64 = 64;

pub fn is_of_a_project_itself(name: &str) -> bool {
    [PROJECT_DIRECTORY_STREAM, COMPILED_PROJECT_STREAM].contains(&name)
        || name.starts_with(COMPILED_CODE_STREAMS)
}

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
    ProjectText { dir: StreamChain, folder: FolderId },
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
        FolderScan {
            folders: self,
            steps,
            tasks: vec![Task::Process(TOP_FOLDER)],
            in_name_order,
        }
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
    Projects(FolderId),
    Project { dir: StreamChain, folder: FolderId },
    Workbooks(FolderId),
    Workbook(StreamChain),
    Presentation(StreamChain),
    Package(StreamChain),
    Scan { folder: FolderId, item: usize },
}

pub struct FolderScan {
    folders: Folders,
    pub steps: FolderSteps,
    tasks: Vec<Task>,
    in_name_order: Option<ChargedList<(FolderId, usize)>>,
}

impl FolderScan {
    pub fn streams_everywhere_named(
        &self,
        name: &str,
    ) -> Option<ChargedList<(StreamChain, FolderId)>> {
        self.in_name_order.as_ref()?;
        let mut found = ChargedList::within(&self.folders.memory);
        for folder in (0..self.folders.items.len()).map(FolderId) {
            for chain in self
                .places_of(folder, name)
                .filter_map(|place| self.chain_in_name_order(place))
            {
                if !found.pushed((chain, folder)) {
                    return None;
                }
            }
        }
        found.sort_unstable();
        found.join_neighbours(|before, next| before == next);
        Some(found)
    }

    pub fn streams_of(
        &self,
        folder: FolderId,
    ) -> impl Iterator<Item = (Option<&str>, StreamChain)> {
        self.folders
            .items_of(folder)
            .iter()
            .filter_map(|item| match item {
                Item::Stream(stream) => Some((stream.name.as_deref(), stream.chain)),
                Item::Folder(_) => None,
            })
    }

    pub fn chain_in_name_order(&self, place: usize) -> Option<StreamChain> {
        let (folder, item) = self.in_name_order.as_ref()?.as_slice().get(place)?;
        match self.folders.items_of(*folder).get(*item)? {
            Item::Stream(stream) => Some(stream.chain),
            Item::Folder(_) => None,
        }
    }

    pub fn places_of(&self, folder: FolderId, name: &str) -> Range<usize> {
        let streams = self
            .in_name_order
            .as_ref()
            .map_or(&[][..], ChargedList::as_slice);
        let wanted = (folder.0, Some(name));
        let first = streams.partition_point(|stream| self.folders.place_of(*stream) < wanted);
        let end = streams.partition_point(|stream| self.folders.place_of(*stream) <= wanted);
        first..end
    }

    pub fn streams_named(&self, folder: FolderId, name: &str) -> Vec<StreamChain> {
        let items = self.folders.items_of(folder);
        if self.in_name_order.is_none() {
            return Self::named_among(items, name);
        }
        self.places_of(folder, name)
            .filter_map(|place| self.chain_in_name_order(place))
            .collect()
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
                        let presentations = self.streams_named(folder, PRESENTATION_STREAM);
                        self.tasks
                            .extend(presentations.into_iter().map(Task::Presentation));
                    }
                    let packages = self.streams_named(folder, PACKAGE_STREAM);
                    self.tasks.extend(packages.into_iter().map(Task::Package));
                }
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
