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
use crate::ole2::walk::{FolderId, TOP_FOLDER};

const MAP_ENTRY_BYTES: u64 = 128;

pub enum StreamsToLookIn<'v> {
    EveryFolder,
    FoldersNotReadWhole(&'v Visited),
}

#[derive(Default)]
pub struct ProjectsLeftOut {
    waiting: VecDeque<ProjectLeftOut>,
    streams: BTreeMap<(FolderId, String), Vec<StreamChain>>,
    _held: Option<GrowingRoom>,
}

#[derive(Debug, Clone, Copy)]
pub struct ProjectLeftOut {
    pub folder: FolderId,
    pub directory: StreamChain,
}

#[derive(Default)]
struct KeptEntry {
    siblings: [Option<EntryIndex>; 2],
    first_child: Option<EntryIndex>,
    stream: Option<(String, StreamChain)>,
    folder: Option<FolderId>,
}

impl KeptEntry {
    fn of(raw: &RawEntry, index: EntryIndex) -> Self {
        let entry = raw.entry(index);
        let holds_others = matches!(entry.entry_type, EntryType::Storage | EntryType::Root);
        Self {
            siblings: [entry.left, entry.right],
            first_child: entry.child.filter(|_| holds_others),
            stream: raw
                .whole_name()
                .filter(|_| entry.entry_type == EntryType::Stream)
                .map(|name| (name, entry.chain)),
            folder: None,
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

impl ProjectsLeftOut {
    pub fn found_in(
        sectors: &Sectors<'_>,
        directory: DirectoryInOrder,
        look_in: &StreamsToLookIn<'_>,
    ) -> Result<Self, InputError> {
        let mut names = sectors.memory().growing_room();
        let Some(mut entries) = kept_entries(sectors, directory, &mut names)? else {
            sectors.note_reading_refused();
            return Ok(Self::default());
        };
        if !each_entry_put_in_its_folder(sectors, &mut entries)? {
            sectors.note_reading_refused();
            return Ok(Self::default());
        }
        let mut waiting = VecDeque::new();
        let mut streams: BTreeMap<(FolderId, String), Vec<StreamChain>> = BTreeMap::new();
        let mut not_read_whole = BTreeSet::new();
        for (index, entry) in (0..).zip(entries.into_items()) {
            let Some((name, chain)) = entry.stream else {
                continue;
            };
            let folder = entry.folder.unwrap_or(TOP_FOLDER);
            if match look_in {
                StreamsToLookIn::EveryFolder => true,
                StreamsToLookIn::FoldersNotReadWhole(read_whole) => !read_whole.holds(index),
            } {
                not_read_whole.insert(folder);
            }
            if name == PROJECT_DIRECTORY_STREAM {
                waiting.push_back(ProjectLeftOut {
                    folder,
                    directory: chain,
                });
            }
            streams.entry((folder, name)).or_default().push(chain);
        }
        waiting.retain(|project: &ProjectLeftOut| not_read_whole.contains(&project.folder));
        Ok(Self {
            waiting,
            streams,
            _held: Some(names),
        })
    }

    pub fn next_project(&mut self) -> Option<ProjectLeftOut> {
        self.waiting.pop_front()
    }

    pub fn streams_named(&self, folder: FolderId, name: &str) -> Vec<StreamChain> {
        self.streams
            .get(&(folder, name.to_owned()))
            .cloned()
            .unwrap_or_default()
    }
}

fn kept_entries(
    sectors: &Sectors<'_>,
    mut directory: DirectoryInOrder,
    names: &mut GrowingRoom,
) -> Result<Option<ChargedList<KeptEntry>>, InputError> {
    let mut entries = ChargedList::within(sectors.memory());
    while let Some(place) = directory.next_place(sectors)? {
        let entry = raw_entry(sectors, place.sector, place.slot)?
            .map_or_else(KeptEntry::default, |raw| KeptEntry::of(&raw, place.index));
        if !(names.grown_by(entry.bytes_kept_of_its_name()) && entries.pushed(entry)) {
            return Ok(None);
        }
    }
    Ok(Some(entries))
}

fn each_entry_put_in_its_folder(
    sectors: &Sectors<'_>,
    entries: &mut ChargedList<KeptEntry>,
) -> Result<bool, InputError> {
    let mut linked = ChargedList::within(sectors.memory());
    for storage in 0..entries.len() {
        let first_child = entries
            .as_slice()
            .get(storage)
            .and_then(|entry| entry.first_child);
        if !first_child.is_none_or(|child| linked.pushed(child)) {
            return Ok(false);
        }
        while let Some(EntryIndex(index)) = linked.pop() {
            sectors.charge_a_unit_walked()?;
            let Some(entry) = usize::try_from(index)
                .ok()
                .filter(|index| *index > 0)
                .and_then(|index| entries.get_mut(index))
            else {
                continue;
            };
            if entry.folder.is_some() {
                continue;
            }
            entry.folder = Some(FolderId(storage));
            for sibling in entry.siblings.into_iter().flatten() {
                if !linked.pushed(sibling) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}
