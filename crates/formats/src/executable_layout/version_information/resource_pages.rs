use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::version_information::AddressMap;

const PAGE_BYTES: u64 = 4096;
const ADDRESS_LOOKUP_BYTES: u64 = 16;
const KEY_RECORD_BYTES: u64 = 8;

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
        let Some(end) = at.checked_add(length) else {
            return Ok(None);
        };
        if end > self.length() {
            return Ok(None);
        }
        self.work
            .charge_bytes_within_the_budget(ByteWork::Decoded, length)?;
        let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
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
                return Ok(None);
            };
            if piece.is_empty() {
                return Ok(None);
            }
            bytes.extend_from_slice(piece);
            position = wanted_end;
        }
        Ok(Some(bytes))
    }

    pub fn file_offset(
        &self,
        addresses: &dyn AddressMap,
        address: u32,
    ) -> Result<Option<u64>, InputError> {
        self.work
            .charge_bytes_within_the_budget(ByteWork::Decoded, ADDRESS_LOOKUP_BYTES)?;
        Ok(addresses.file_offset(address).map(u64::from))
    }

    pub fn charge_keys(&self, keys: usize) -> Result<(), InputError> {
        self.work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            u64::try_from(keys)
                .unwrap_or(u64::MAX)
                .saturating_mul(KEY_RECORD_BYTES),
        )
    }

    pub fn u16_at(&mut self, at: u64) -> Result<Option<u16>, InputError> {
        Ok(self
            .bytes(at, 2)?
            .and_then(|bytes| <[u8; 2]>::try_from(bytes.as_slice()).ok())
            .map(u16::from_le_bytes))
    }

    pub fn u32_at(&mut self, at: u64) -> Result<Option<u32>, InputError> {
        Ok(self
            .bytes(at, 4)?
            .and_then(|bytes| <[u8; 4]>::try_from(bytes.as_slice()).ok())
            .map(u32::from_le_bytes))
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
