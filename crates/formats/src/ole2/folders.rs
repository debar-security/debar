use std::collections::BTreeMap;

use crate::held_bytes::{BoundedMemory, GrowingRoom};

use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::walk::{FolderId, TOP_FOLDER};

const PROJECT_DIRECTORY_STREAM: &str = "dir";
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
    items: Vec<Vec<Item>>,
    ordinals: BTreeMap<Option<String>, u32>,
    room: GrowingRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderOutput {
    Stream(StreamChain),
    ProjectText { dir: StreamChain, folder: FolderId },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderSteps {
    pub projects_are_read: bool,
    pub streams_are_scanned: bool,
}

impl Folders {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            items: vec![Vec::new()],
            ordinals: BTreeMap::new(),
            room: memory.growing_room(),
        }
    }

    #[must_use]
    pub fn stream_added(
        &mut self,
        folder: FolderId,
        chain: StreamChain,
        name: Option<String>,
    ) -> bool {
        let name_bytes = name.as_ref().map_or(0, String::capacity);
        let bytes = bytes_of::<Item>(2)
            .saturating_add(MAP_ENTRY_BYTES)
            .saturating_add(
                u64::try_from(name_bytes)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(2),
            );
        if !self.room.grown_by(bytes) {
            return false;
        }
        let ordinal = self.ordinals.entry(name.clone()).or_insert(0);
        *ordinal = ordinal.saturating_add(1);
        let stored = StoredStream {
            chain,
            name,
            ordinal: *ordinal,
        };
        if let Some(items) = self.items.get_mut(folder.0) {
            items.push(Item::Stream(stored));
        }
        true
    }

    #[must_use]
    pub fn folder_added(&mut self, folder: FolderId, inner: FolderId) -> bool {
        let new_folders = inner.0.saturating_add(1).saturating_sub(self.items.len());
        let bytes = bytes_of::<Vec<Item>>(new_folders.saturating_mul(2))
            .saturating_add(bytes_of::<Item>(2));
        if !self.room.grown_by(bytes) {
            return false;
        }
        while self.items.len() <= inner.0 {
            self.items.push(Vec::new());
        }
        if let Some(items) = self.items.get_mut(folder.0) {
            items.push(Item::Folder(inner));
        }
        true
    }

    pub fn scan_order(self, steps: FolderSteps) -> FolderScan {
        FolderScan {
            folders: self,
            steps,
            tasks: vec![Task::Process(TOP_FOLDER)],
        }
    }

    fn items_of(&self, folder: FolderId) -> &[Item] {
        self.items.get(folder.0).map_or(&[], Vec::as_slice)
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
    Scan { folder: FolderId, item: usize },
}

pub struct FolderScan {
    folders: Folders,
    steps: FolderSteps,
    tasks: Vec<Task>,
}

impl FolderScan {
    pub fn streams_named(&self, folder: FolderId, name: &str) -> Vec<StreamChain> {
        self.folders
            .items_of(folder)
            .iter()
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
                    if self.steps.projects_are_read {
                        self.tasks.push(Task::Projects(folder));
                    }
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

fn bytes_of<T>(count: usize) -> u64 {
    u64::try_from(count)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(size_of::<T>()).unwrap_or(u64::MAX))
}
