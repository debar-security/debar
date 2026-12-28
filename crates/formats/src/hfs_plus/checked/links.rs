use debar_matching::WorkMeter;

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::catalog_record::FileRecord;
use crate::hfs_plus::checked::{Checked, Stopped, agreed, held};

const FOLDER_OF_LINKED_FILES: &[u8] =
    b"\0\0\0\0\0\0\0\0\0H\0F\0S\0+\0 \0P\0r\0i\0v\0a\0t\0e\0 \0D\0a\0t\0a";
const LINKED_FILE: &[u8] = b"\0i\0N\0o\0d\0e";
const THE_ROOT: u32 = 2;
const FLAGS_AT: usize = 2;
const FIRST_LINK_AT: usize = 4;
const LINK_BEFORE_AT: usize = 32;
const LINK_AFTER_AT: usize = 36;
const MODE_AT: usize = 42;
const TYPE_IN_THE_MODE: u16 = 0o170_000;
const REGULAR_FILE: u16 = 0o100_000;
const LINKED_NUMBER_AT: usize = 44;
const TYPE_AND_CREATOR_AT: usize = 48;
const TYPE_AND_CREATOR_OF_A_LINK: &[u8] = b"hlnkhfs+";
const TYPE_AND_CREATOR_OF_A_LINKED_FOLDER: &[u8] = b"fdrpMACS";
const IS_CHAINED: u16 = 0x20;
const DIGITS_OF_A_NUMBER: usize = 10;
const UNITS_FOR_A_LINK: u64 = 32;

pub struct Named<'n> {
    pub number: u32,
    pub parent: u32,
    pub name: &'n [u8],
}

struct Link {
    leads_to: u32,
    number: u32,
    before: u32,
    after: u32,
    is_chained: bool,
}

struct LinkedFile {
    known_as: u32,
    links: u32,
    first_link: u32,
    is_chained: bool,
}

pub struct Links {
    folder: Option<u32>,
    found: ChargedList<Link>,
    linked: ChargedList<LinkedFile>,
}

impl Links {
    pub fn none(memory: &BoundedMemory) -> Self {
        Self {
            folder: None,
            found: ChargedList::within(memory),
            linked: ChargedList::within(memory),
        }
    }

    pub fn folder(&mut self, folder: &Named<'_>, record: &[u8]) -> Checked<()> {
        if big_endian_u16(record, FLAGS_AT) & IS_CHAINED != 0 {
            return Err(Stopped::NotBuilt);
        }
        if folder.parent == THE_ROOT && folder.name == FOLDER_OF_LINKED_FILES {
            self.folder = Some(folder.number);
        }
        Ok(())
    }

    pub fn file(&mut self, file: &Named<'_>, record: &[u8]) -> Checked<()> {
        let is_chained = big_endian_u16(record, FLAGS_AT) & IS_CHAINED != 0;
        let type_and_creator = record.get(TYPE_AND_CREATOR_AT..).unwrap_or_default();
        if type_and_creator.starts_with(TYPE_AND_CREATOR_OF_A_LINK) {
            let data = FileRecord::at(record, 0).data;
            agreed(data.length == 0 && data.blocks == 0)?;
            return held(self.found.pushed(Link {
                leads_to: big_endian_u32(record, LINKED_NUMBER_AT),
                number: file.number,
                before: big_endian_u32(record, LINK_BEFORE_AT),
                after: big_endian_u32(record, LINK_AFTER_AT),
                is_chained,
            }));
        }
        if type_and_creator.starts_with(TYPE_AND_CREATOR_OF_A_LINKED_FOLDER) && is_chained {
            return Err(Stopped::NotBuilt);
        }
        let known_as = file
            .name
            .strip_prefix(LINKED_FILE)
            .filter(|_| Some(file.parent) == self.folder)
            .and_then(number_in);
        let Some(known_as) = known_as else {
            let is_regular = big_endian_u16(record, MODE_AT) & TYPE_IN_THE_MODE == REGULAR_FILE;
            return agreed(
                !is_chained && (!is_regular || big_endian_u32(record, LINKED_NUMBER_AT) <= 1),
            );
        };
        held(self.linked.pushed(LinkedFile {
            known_as,
            links: big_endian_u32(record, LINKED_NUMBER_AT),
            first_link: big_endian_u32(record, FIRST_LINK_AT),
            is_chained,
        }))
    }

    pub fn agree(&mut self, work: &WorkMeter) -> Checked<()> {
        let all = self.found.len().saturating_add(self.linked.len());
        work.charge_within_the_budget(
            u64::try_from(all)
                .unwrap_or(u64::MAX)
                .saturating_mul(UNITS_FOR_A_LINK),
        )?;
        self.found.sort_by_key(|link| (link.leads_to, link.number));
        self.linked.sort_by_key(|linked| linked.known_as);
        let mut left = self.found.as_slice();
        for linked in self.linked.as_slice() {
            let those_before = left.partition_point(|link| link.leads_to < linked.known_as);
            let those = left.partition_point(|link| link.leads_to <= linked.known_as);
            let links = left.get(..those).unwrap_or_default();
            agreed(those_before == 0 && !links.is_empty())?;
            linked.agrees_with(links)?;
            left = left.get(those..).unwrap_or_default();
        }
        agreed(left.is_empty())
    }
}

impl LinkedFile {
    fn agrees_with(&self, links: &[Link]) -> Checked<()> {
        agreed(u32::try_from(links.len()) == Ok(self.links))?;
        let stands_alone = |link: &Link| !link.is_chained && link.before == 0 && link.after == 0;
        if !self.is_chained && self.first_link == 0 && links.iter().all(stands_alone) {
            return Ok(());
        }
        agreed(self.is_chained)?;
        let mut before = 0;
        let mut next = self.first_link;
        for _ in links {
            let at = links.partition_point(|link| link.number < next);
            let link = links
                .get(at)
                .filter(|link| link.number == next && link.before == before && link.is_chained)
                .ok_or(Stopped::Contradicted)?;
            before = link.number;
            next = link.after;
        }
        agreed(next == 0)
    }
}

fn number_in(digits: &[u8]) -> Option<u32> {
    let units = digits.as_chunks::<2>().0;
    if units.is_empty() || units.len() > DIGITS_OF_A_NUMBER {
        return None;
    }
    units.iter().try_fold(0u32, |number, unit| match unit {
        [0, digit @ b'0'..=b'9'] => number
            .checked_mul(10)?
            .checked_add(u32::from(digit.saturating_sub(b'0'))),
        _ => None,
    })
}
