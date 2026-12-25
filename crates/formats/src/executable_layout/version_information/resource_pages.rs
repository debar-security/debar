use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use debar_matching::{ByteWork, ResourceWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::version_information::AddressMap;

const PAGE_BYTES: u64 = 4096;
const DIRECTORY_HEADER_LENGTH: usize = 16;

pub struct EntriesListed {
    pub named: u16,
    pub ids: u16,
}

pub struct ResourcePages<'o> {
    object: &'o dyn ObjectBytes,
    work: &'o WorkMeter,
    pages: BTreeMap<u64, Vec<u8>>,
}

impl<'o> ResourcePages<'o> {
    pub fn new(object: &'o dyn ObjectBytes, work: &'o WorkMeter) -> Self {
        Self {
            object,
            work,
            pages: BTreeMap::new(),
        }
    }

    pub fn length(&self) -> u64 {
        self.object.length()
    }

    pub fn bytes(&mut self, at: u64, length: u64) -> Result<Option<Vec<u8>>, InputError> {
        let mut bytes = Vec::new();
        let read = self.each_piece(at, length, &mut |piece| {
            if bytes.is_empty() {
                bytes.reserve_exact(usize::try_from(length).unwrap_or(0));
            }
            bytes.extend_from_slice(piece);
        })?;
        Ok(read.then_some(bytes))
    }

    fn fixed_bytes<const LENGTH: usize>(
        &mut self,
        at: u64,
    ) -> Result<Option<[u8; LENGTH]>, InputError> {
        let mut bytes = [0; LENGTH];
        let mut unfilled = &mut bytes[..];
        let read = self.each_piece(at, as_length(LENGTH), &mut |piece| {
            if let Some((filled, rest)) =
                std::mem::take(&mut unfilled).split_at_mut_checked(piece.len())
            {
                filled.copy_from_slice(piece);
                unfilled = rest;
            }
        })?;
        Ok(read.then_some(bytes))
    }

    fn each_piece(
        &mut self,
        at: u64,
        length: u64,
        take: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::Resource(ResourceWork::FieldFound))?;
        let Some(end) = at.checked_add(length) else {
            return Ok(false);
        };
        if end > self.length() {
            return Ok(false);
        }
        self.work
            .charge_bytes_within_the_budget(ByteWork::Decoded, length)?;
        let mut position = at;
        while position < end {
            let page_start = position
                .checked_div(PAGE_BYTES)
                .unwrap_or(0)
                .saturating_mul(PAGE_BYTES);
            let page = self.page(page_start)?;
            let page_end = page_start.saturating_add(u64::try_from(page.len()).unwrap_or(0));
            let wanted_end = end.min(page_end);
            let from = usize::try_from(position.saturating_sub(page_start)).unwrap_or(0);
            let to = usize::try_from(wanted_end.saturating_sub(page_start)).unwrap_or(0);
            let Some(piece) = page.get(from..to) else {
                return Ok(false);
            };
            if piece.is_empty() {
                return Ok(false);
            }
            take(piece);
            position = wanted_end;
        }
        Ok(true)
    }

    pub fn file_offset(
        &self,
        addresses: &dyn AddressMap,
        address: u32,
    ) -> Result<Option<u64>, InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::Resource(ResourceWork::AddressFound))?;
        Ok(addresses.file_offset(address).map(u64::from))
    }

    pub fn listed_in_a_directory(&mut self, at: u64) -> Result<Option<EntriesListed>, InputError> {
        let header: Option<[u8; DIRECTORY_HEADER_LENGTH]> = self.fixed_bytes(at)?;
        Ok(header.map(|[.., n0, n1, i0, i1]| EntriesListed {
            named: u16::from_le_bytes([n0, n1]),
            ids: u16::from_le_bytes([i0, i1]),
        }))
    }

    pub fn charge_entries(&self, entries: u64) -> Result<(), InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::Resource(ResourceWork::EntriesListed {
                entries,
            }))
    }

    pub fn charge_records(&self, records: usize) -> Result<(), InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::Resource(ResourceWork::RecordsKept {
                records,
            }))
    }

    pub fn charge_name(&self, bytes: u64) -> Result<(), InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::Resource(ResourceWork::NameRead { bytes }))
    }

    pub fn u16_at(&mut self, at: u64) -> Result<Option<u16>, InputError> {
        Ok(self.fixed_bytes(at)?.map(u16::from_le_bytes))
    }

    pub fn u32_at(&mut self, at: u64) -> Result<Option<u32>, InputError> {
        Ok(self.fixed_bytes(at)?.map(u32::from_le_bytes))
    }

    fn page(&mut self, page_start: u64) -> Result<&[u8], InputError> {
        let object = self.object;
        match self.pages.entry(page_start) {
            Entry::Occupied(read) => Ok(read.into_mut()),
            Entry::Vacant(unread) => {
                let page_length = object.length().saturating_sub(page_start).min(PAGE_BYTES);
                let mut contents = vec![0u8; usize::try_from(page_length).unwrap_or(0)];
                object.read_at(page_start, &mut contents)?;
                Ok(unread.insert(contents))
            }
        }
    }
}

fn as_length(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}
