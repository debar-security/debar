use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::GrowingRoom;
use crate::ole2::directory::{EntryIndex, EntryType, RawEntry, raw_entry};
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::StreamChain;

const MAP_ENTRY_BYTES: u64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Folder(usize);

pub struct StreamOfAFolder {
    pub index: EntryIndex,
    pub folder: Folder,
    pub name: String,
    pub chain: StreamChain,
}

pub fn streams_by_folder(
    sectors: &Sectors<'_>,
    directory: DirectoryInOrder,
    names: &mut GrowingRoom,
) -> Result<Option<impl Iterator<Item = StreamOfAFolder> + use<>>, InputError> {
    let kept = kept_entries(sectors, directory, names)?;
    let Some((entries, mut folders)) = kept.and_then(|entries| {
        let folders = joined_by_their_siblings(sectors, &entries)?;
        Some((entries, folders))
    }) else {
        return Ok(None);
    };
    let each = (0..).zip(entries.into_items()).zip(0usize..);
    Ok(Some(each.filter_map(move |((index, entry), place)| {
        let (name, chain) = entry.stream?;
        Some(StreamOfAFolder {
            index: EntryIndex(index),
            folder: Folder(folders.folder_of(place)),
            name,
            chain,
        })
    })))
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
