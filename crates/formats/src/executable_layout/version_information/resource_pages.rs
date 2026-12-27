use std::collections::VecDeque;

use debar_matching::{ProgramResourceWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::version_information::AddressMap;

const PAGE_BYTES: u64 = 4096;
const PAGES_KEPT: usize = 32;

pub struct ResourcePages<'o> {
    object: &'o dyn ObjectBytes,
    work: &'o WorkMeter,
    pages: VecDeque<(u64, Vec<u8>)>,
    left_to_read_in_whole_pages: u64,
}

impl<'o> ResourcePages<'o> {
    pub fn new(object: &'o dyn ObjectBytes, work: &'o WorkMeter) -> Self {
        Self {
            object,
            work,
            pages: VecDeque::with_capacity(PAGES_KEPT),
            left_to_read_in_whole_pages: object.length().saturating_add(PAGE_BYTES),
        }
    }

    pub fn length(&self) -> u64 {
        self.object.length()
    }

    pub fn charge(&self, walked: ProgramResourceWork) -> Result<(), InputError> {
        self.work.charge_program_resources_within_the_budget(walked)
    }

    pub fn bytes(&mut self, at: u64, length: u64) -> Result<Option<Vec<u8>>, InputError> {
        if !self.holds(at, length) {
            return Ok(None);
        }
        let mut bytes = vec![0; usize::try_from(length).unwrap_or(0)];
        Ok(self.fills(at, &mut bytes)?.then_some(bytes))
    }

    pub fn array_at<const BYTES: usize>(
        &mut self,
        at: u64,
    ) -> Result<Option<[u8; BYTES]>, InputError> {
        let mut bytes = [0; BYTES];
        Ok(self.fills(at, &mut bytes)?.then_some(bytes))
    }

    pub fn u16_at(&mut self, at: u64) -> Result<Option<u16>, InputError> {
        Ok(self.array_at(at)?.map(u16::from_le_bytes))
    }

    pub fn u32_at(&mut self, at: u64) -> Result<Option<u32>, InputError> {
        Ok(self.array_at(at)?.map(u32::from_le_bytes))
    }

    pub fn file_offset(
        &self,
        addresses: &dyn AddressMap,
        address: u32,
    ) -> Result<Option<u64>, InputError> {
        self.charge(ProgramResourceWork::AddressLookedUp)?;
        Ok(addresses.file_offset(address).map(u64::from))
    }

    fn holds(&self, at: u64, length: u64) -> bool {
        at.checked_add(length)
            .is_some_and(|end| end <= self.length())
    }

    fn fills(&mut self, at: u64, mut unfilled: &mut [u8]) -> Result<bool, InputError> {
        let length = u64::try_from(unfilled.len()).unwrap_or(u64::MAX);
        if !self.holds(at, length) {
            return Ok(false);
        }
        self.charge(ProgramResourceWork::Read { bytes: length })?;
        let mut position = at;
        while !unfilled.is_empty() {
            let page_start = position
                .checked_div(PAGE_BYTES)
                .unwrap_or(0)
                .saturating_mul(PAGE_BYTES);
            let Some(page) = self.page(page_start)? else {
                self.object.read_at(position, unfilled)?;
                return Ok(true);
            };
            let from = usize::try_from(position.saturating_sub(page_start)).unwrap_or(0);
            let held = page.get(from..).unwrap_or_default();
            let taken = held.len().min(unfilled.len());
            let (filled, rest) = unfilled.split_at_mut(taken);
            let Some(piece) = held.get(..taken).filter(|piece| !piece.is_empty()) else {
                return Ok(false);
            };
            filled.copy_from_slice(piece);
            unfilled = rest;
            position = position.saturating_add(u64::try_from(taken).unwrap_or(0));
        }
        Ok(true)
    }

    fn page(&mut self, page_start: u64) -> Result<Option<&[u8]>, InputError> {
        let kept = self
            .pages
            .iter()
            .rposition(|(start, _)| *start == page_start);
        self.charge(ProgramResourceWork::PagesLookedAt {
            pages: self.pages.len().saturating_sub(kept.unwrap_or(0)),
        })?;
        if kept.is_none() {
            self.charge(ProgramResourceWork::ReadPastThePagesKept)?;
            if !self.reads_a_page(page_start)? {
                return Ok(None);
            }
        }
        let page = match kept {
            Some(kept) => self.pages.get(kept),
            None => self.pages.back(),
        };
        Ok(page.map(|(_, contents)| contents.as_slice()))
    }

    fn reads_a_page(&mut self, page_start: u64) -> Result<bool, InputError> {
        let page_length = self
            .object
            .length()
            .saturating_sub(page_start)
            .min(PAGE_BYTES);
        let Some(left) = self.left_to_read_in_whole_pages.checked_sub(page_length) else {
            return Ok(false);
        };
        self.left_to_read_in_whole_pages = left;
        let mut contents = Vec::new();
        if self.pages.len() >= PAGES_KEPT
            && let Some((_, let_go)) = self.pages.pop_front()
        {
            contents = let_go;
        }
        contents.resize(usize::try_from(page_length).unwrap_or(0), 0);
        self.object.read_at(page_start, &mut contents)?;
        self.pages.push_back((page_start, contents));
        Ok(true)
    }
}
