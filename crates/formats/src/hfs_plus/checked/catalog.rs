use std::cmp::Ordering;

use debar_matching::WorkMeter;
use sha2::{Digest as _, Sha256};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::catalog_record::{FILE, FILE_RECORD_BYTES, FOLDER, FileRecord, THREADS};
use crate::hfs_plus::checked::counts::CountsOfAVolume;
use crate::hfs_plus::checked::links::{Links, Named};
use crate::hfs_plus::checked::pieces::Pieces;
use crate::hfs_plus::checked::tree_in_order::{Record, RecordsOfATree, each_record_in_order};
use crate::hfs_plus::checked::{Checked, Stopped, agreed, held};
use crate::hfs_plus::folded_names::{compared_by_units, compared_without_regard_to_case};
use crate::hfs_plus::forks::KindOfFork;
use crate::hfs_plus::volume::Volume;
use crate::object::Object;

const BYTES_OF_A_FULL_KEY: u16 = 516;
const KEY_WITHOUT_A_NAME: usize = 6;
const UNITS_AT: usize = 4;
const UNITS_OF_A_NAME: std::ops::RangeInclusive<usize> = 1..=255;
const COMPARED_WITHOUT_REGARD_TO_CASE: u8 = 0xcf;
const COMPARED_BY_UNITS: u8 = 0xbc;
const MARK_OF_ONE_THAT_MAY_REGARD_CASE: &[u8] = b"HX";
const FOLDER_RECORD_BYTES: usize = 88;
const FLAGS_AT: usize = 2;
const CHILDREN_AT: usize = 4;
const NUMBER_AT: usize = 8;
const MODE_AT: usize = 42;
const FOLDERS_IN_IT_AT: usize = 84;
const PARENT_IN_A_THREAD_AT: usize = 4;
const NAME_IN_A_THREAD_AT: usize = 8;
const HAS_A_THREAD: u16 = 0x02;
const FLAGS_OF_A_FILE_ALONE: u16 = 0x03;
const WHAT_THE_FINDER_KEEPS_AT: usize = 56;
const NAME_IS_LOCKED: u16 = 0x1000;
const HAS_ATTRIBUTES: u16 = 0x04;
const HAS_A_LIST_OF_ACCESS: u16 = 0x08;
const HAS_ITS_FOLDERS_COUNTED: u16 = 0x10;
const PARENT_OF_THE_ROOT: u32 = 1;
const THE_ROOT: u32 = 2;
const FIRST_NUMBER_OF_A_FILE: u32 = 16;
const TYPE_IN_THE_MODE: u16 = 0o170_000;
const TYPE_OF_A_FOLDER: u16 = 0o040_000;
const TYPES_OF_A_FILE: [u16; 6] = [
    0o010_000, 0o020_000, 0o060_000, 0o100_000, 0o120_000, 0o140_000,
];
const ENCODING_AT: usize = 80;
const ENCODING_IN_ITS_FIELD: u32 = 0x7f;
const ENCODINGS_LISTED: u32 = 48;
const UNITS_FOR_A_NAME: u64 = 128;
const UNITS_FOR_AN_ENTRY: u64 = 32;
const UNITS_FOR_A_STEP: u64 = 8;

type DigestOfAName = [u8; 32];

struct Entry {
    number: u32,
    parent: u32,
    name: DigestOfAName,
    children: Option<u32>,
    folders_in_it: Option<u32>,
    says_it_has: u16,
    has: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeadsToTheRoot {
    NotFollowed,
    BeingFollowed,
    Yes,
}

struct Thread {
    number: u32,
    parent: u32,
    name: DigestOfAName,
    is_of_a_folder: bool,
    children: u32,
    folders_in_it: u32,
    leads: LeadsToTheRoot,
}

pub struct CatalogChecked {
    work: WorkMeter,
    entries: ChargedList<Entry>,
    threads: ChargedList<Thread>,
    links: Links,
    files: u32,
    folders: u32,
    encodings: u64,
}

struct Reading<'r, 'v, 'o> {
    catalog: &'r mut CatalogChecked,
    pieces: &'r mut Pieces<'v, 'o>,
    may_regard_case: bool,
    regards_case: bool,
}

impl CatalogChecked {
    pub fn read(
        file: &Object<'_>,
        volume: &Volume,
        pieces: &mut Pieces<'_, '_>,
        memory: &BoundedMemory,
    ) -> Checked<Self> {
        let mut catalog = Self {
            work: file.work(),
            entries: ChargedList::within(memory),
            threads: ChargedList::within(memory),
            links: Links::none(memory),
            files: 0,
            folders: 0,
            encodings: 0,
        };
        each_record_in_order(
            file,
            memory,
            &mut Reading {
                catalog: &mut catalog,
                pieces,
                may_regard_case: volume.mark.starts_with(MARK_OF_ONE_THAT_MAY_REGARD_CASE),
                regards_case: false,
            },
        )?;
        catalog.entries_sorted()?;
        Ok(catalog)
    }

    fn entries_sorted(&mut self) -> Checked<()> {
        let entries = u64::try_from(self.entries.len()).unwrap_or(u64::MAX);
        self.work
            .charge_within_the_budget(entries.saturating_mul(UNITS_FOR_AN_ENTRY))?;
        self.entries.sort_by_key(|entry| entry.number);
        Ok(())
    }

    fn digest_of(&self, name: &[u8]) -> Checked<DigestOfAName> {
        self.work.charge_within_the_budget(
            UNITS_FOR_A_NAME.saturating_add(u64::try_from(name.len()).unwrap_or(u64::MAX)),
        )?;
        Ok(Sha256::digest(name).into())
    }

    pub fn has_an_attribute(&mut self, number: u32, is_a_list_of_access: bool) -> Checked<()> {
        let has = if is_a_list_of_access {
            HAS_ATTRIBUTES | HAS_A_LIST_OF_ACCESS
        } else {
            HAS_ATTRIBUTES
        };
        self.work.charge_within_the_budget(UNITS_FOR_A_STEP)?;
        let entries = self.entries.as_slice();
        let at = entries.partition_point(|entry| entry.number < number);
        self.entries
            .get_mut(at)
            .filter(|entry| entry.number == number)
            .ok_or(Stopped::Contradicted)?
            .has |= has;
        Ok(())
    }

    pub fn agrees_with(&mut self, counts: &CountsOfAVolume) -> Checked<()> {
        agreed(
            self.files == counts.files
                && self.folders == counts.folders.saturating_add(1)
                && self.encodings & !counts.encodings == 0
                && self.entries.len() == self.threads.len(),
        )?;
        for (entry, thread) in self.entries.as_slice().iter().zip(self.threads.as_slice()) {
            agreed(
                entry.number == thread.number
                    && entry.parent == thread.parent
                    && entry.name == thread.name
                    && entry.children.is_some() == thread.is_of_a_folder
                    && entry.children.unwrap_or(0) == thread.children
                    && entry
                        .folders_in_it
                        .is_none_or(|folders| folders == thread.folders_in_it)
                    && entry.says_it_has == entry.has
                    && (entry.number == THE_ROOT || entry.number >= FIRST_NUMBER_OF_A_FILE)
                    && (entry.number == THE_ROOT) == (entry.parent == PARENT_OF_THE_ROOT)
                    && counts
                        .numbers_end_before
                        .is_none_or(|end| entry.number < end),
            )?;
        }
        self.every_folder_leads_to_the_root()?;
        self.links.agree(&self.work)
    }

    fn every_folder_leads_to_the_root(&mut self) -> Checked<()> {
        for start in 0..self.threads.len() {
            for (from, to) in [
                (LeadsToTheRoot::NotFollowed, LeadsToTheRoot::BeingFollowed),
                (LeadsToTheRoot::BeingFollowed, LeadsToTheRoot::Yes),
            ] {
                let mut at = start;
                loop {
                    self.work.charge_within_the_budget(UNITS_FOR_A_STEP)?;
                    let thread = self.threads.get_mut(at).ok_or(Stopped::Contradicted)?;
                    if thread.leads != from {
                        agreed(thread.leads == LeadsToTheRoot::Yes)?;
                        break;
                    }
                    thread.leads = to;
                    if thread.number == THE_ROOT {
                        thread.leads = LeadsToTheRoot::Yes;
                        break;
                    }
                    let parent = thread.parent;
                    at = self
                        .threads
                        .as_slice()
                        .partition_point(|thread| thread.number < parent);
                    agreed(
                        self.threads
                            .as_slice()
                            .get(at)
                            .is_some_and(|thread| thread.number == parent),
                    )?;
                }
            }
        }
        Ok(())
    }
}

impl RecordsOfATree for Reading<'_, '_, '_> {
    fn takes_keys_up_to(&mut self, longest: u16, compared_as: u8) -> bool {
        self.regards_case = self.may_regard_case && compared_as == COMPARED_BY_UNITS;
        let is_known = self.regards_case
            || compared_as == COMPARED_WITHOUT_REGARD_TO_CASE
            || (compared_as == 0 && !self.may_regard_case);
        longest == BYTES_OF_A_FULL_KEY && is_known
    }

    fn is_a_key(&self, key: &[u8]) -> bool {
        let units = usize::from(big_endian_u16(key, UNITS_AT));
        key.len() == KEY_WITHOUT_A_NAME.saturating_add(units.saturating_mul(2))
            && key.len() <= usize::from(BYTES_OF_A_FULL_KEY)
    }

    fn compared(&self, one: &[u8], other: &[u8]) -> Ordering {
        big_endian_u32(one, 0)
            .cmp(&big_endian_u32(other, 0))
            .then_with(|| {
                if self.regards_case {
                    compared_by_units(name_in(one), name_in(other))
                } else {
                    compared_without_regard_to_case(name_in(one), name_in(other))
                }
            })
    }

    fn next(&mut self, record: Record<'_>) -> Checked<()> {
        let kind = big_endian_u16(record.body, 0);
        if THREADS.contains(&kind) {
            return self.thread(record, kind == FOLDER.saturating_add(2));
        }
        let name = record.key.get(KEY_WITHOUT_A_NAME..).unwrap_or_default();
        let parent = big_endian_u32(record.key, 0);
        let flags = big_endian_u16(record.body, FLAGS_AT);
        let is_a_folder = kind == FOLDER;
        let (length, count) = match kind {
            FOLDER => (FOLDER_RECORD_BYTES, &mut self.catalog.folders),
            FILE => (FILE_RECORD_BYTES, &mut self.catalog.files),
            _ => return Err(Stopped::Contradicted),
        };
        *count = count.saturating_add(1);
        let mode = big_endian_u16(record.body, MODE_AT);
        let type_in_it = mode & TYPE_IN_THE_MODE;
        let is_of_its_type = if is_a_folder {
            type_in_it == TYPE_OF_A_FOLDER
        } else {
            TYPES_OF_A_FILE.contains(&type_in_it)
        };
        agreed(!name.is_empty() && record.body.len() == length && (mode == 0 || is_of_its_type))?;
        let encoding = big_endian_u32(record.body, ENCODING_AT) & ENCODING_IN_ITS_FIELD;
        if encoding < ENCODINGS_LISTED {
            self.catalog.encodings |= 1u64.wrapping_shl(encoding);
        }
        self.one_more_in(parent, is_a_folder)?;
        let entry = Entry {
            number: big_endian_u32(record.body, NUMBER_AT),
            parent,
            name: self.catalog.digest_of(name)?,
            children: is_a_folder.then(|| big_endian_u32(record.body, CHILDREN_AT)),
            folders_in_it: (is_a_folder && flags & HAS_ITS_FOLDERS_COUNTED != 0)
                .then(|| big_endian_u32(record.body, FOLDERS_IN_IT_AT)),
            says_it_has: flags & (HAS_ATTRIBUTES | HAS_A_LIST_OF_ACCESS),
            has: 0,
        };
        if is_a_folder {
            self.catalog
                .links
                .folder(&entry_named(&entry, name), record.body)?;
            agreed(flags & FLAGS_OF_A_FILE_ALONE == 0)?;
            let is_the_root = big_endian_u32(record.body, NUMBER_AT) == THE_ROOT;
            let says_the_finder = big_endian_u16(record.body, WHAT_THE_FINDER_KEEPS_AT);
            agreed(!is_the_root || says_the_finder & NAME_IS_LOCKED == 0)?;
        } else {
            agreed(flags & HAS_A_THREAD != 0)?;
            let file = FileRecord::at(record.body, 0);
            self.pieces
                .fork(&file.data, file.number, KindOfFork::Data)?;
            self.pieces
                .fork(&file.resource, file.number, KindOfFork::Resource)?;
            self.catalog
                .links
                .file(&entry_named(&entry, name), record.body)?;
        }
        held(self.catalog.entries.pushed(entry))
    }
}

fn name_in(key: &[u8]) -> &[u8] {
    key.get(KEY_WITHOUT_A_NAME..).unwrap_or_default()
}

const fn entry_named<'n>(entry: &Entry, name: &'n [u8]) -> Named<'n> {
    Named {
        number: entry.number,
        parent: entry.parent,
        name,
    }
}

impl Reading<'_, '_, '_> {
    fn thread(&mut self, record: Record<'_>, is_of_a_folder: bool) -> Checked<()> {
        let units = usize::from(big_endian_u16(record.body, NAME_IN_A_THREAD_AT));
        let name_at = NAME_IN_A_THREAD_AT.saturating_add(2);
        let name_ends_at = name_at.saturating_add(units.saturating_mul(2));
        agreed(
            record.key.len() == KEY_WITHOUT_A_NAME
                && UNITS_OF_A_NAME.contains(&units)
                && record.body.len() == name_ends_at,
        )?;
        let thread = Thread {
            number: big_endian_u32(record.key, 0),
            parent: big_endian_u32(record.body, PARENT_IN_A_THREAD_AT),
            name: self
                .catalog
                .digest_of(record.body.get(name_at..name_ends_at).unwrap_or_default())?,
            is_of_a_folder,
            children: 0,
            folders_in_it: 0,
            leads: LeadsToTheRoot::NotFollowed,
        };
        held(self.catalog.threads.pushed(thread))
    }

    fn one_more_in(&mut self, parent: u32, is_a_folder: bool) -> Checked<()> {
        if parent == PARENT_OF_THE_ROOT {
            return Ok(());
        }
        let thread = self
            .catalog
            .threads
            .last_mut()
            .filter(|thread| thread.number == parent)
            .ok_or(Stopped::Contradicted)?;
        thread.children = thread.children.saturating_add(1);
        thread.folders_in_it = thread.folders_in_it.saturating_add(u32::from(is_a_folder));
        Ok(())
    }
}
