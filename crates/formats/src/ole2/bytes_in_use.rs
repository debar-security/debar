use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::ole2::header::Geometry;

const HIGHEST_SECTOR: u32 = 0xffff_fffa;
const END_OF_CHAIN: u32 = 0xffff_fffe;
const ENTRY_BYTES: u64 = 4;
const MINI_STREAM_CUTOFF: u32 = 4096;
const ROOT_START_AT: u64 = 116;
const DIRECTORY_ENTRY_BYTES: usize = 128;
const ENTRY_START_AT: usize = 116;

pub enum Tables {
    Read(ChargedList<ObjectWindow>),
    BeyondTheMemory,
}

pub fn bytes_in_use(
    document: &Object<'_>,
    geometry: &Geometry,
    memory: &BoundedMemory,
) -> Result<Tables, InputError> {
    let book = Book {
        document,
        geometry,
        memory,
    };
    Ok(book.in_use()?.map_or(Tables::BeyondTheMemory, Tables::Read))
}

struct Book<'b, 'o> {
    document: &'b Object<'o>,
    geometry: &'b Geometry,
    memory: &'b BoundedMemory,
}

impl Book<'_, '_> {
    fn in_use(&self) -> Result<Option<ChargedList<ObjectWindow>>, InputError> {
        let Some(fat_sectors) = self.fat_sectors()? else {
            return Ok(None);
        };
        if !self.states_what_is_in_use(fat_sectors.as_slice()) {
            return Ok(Some(ChargedList::of_one(
                self.everything_after_the_header(),
                self.memory,
            )));
        }
        let Some(fat) = self.entries_of(fat_sectors.as_slice())? else {
            return Ok(None);
        };
        let fat = fat.as_slice();
        let directory = u32::from_ne_bytes(self.geometry.first_directory_sector.0.to_ne_bytes());
        let mini_fat = u32::from_ne_bytes(self.geometry.first_mini_fat_sector.0.to_ne_bytes());
        let mini_stream = self
            .field_of_sector(directory, ROOT_START_AT)?
            .unwrap_or(END_OF_CHAIN);
        let (Some(directory), Some(mini_fat), Some(mini_stream)) = (
            self.chain(fat, directory),
            self.chain(fat, mini_fat),
            self.chain(fat, mini_stream),
        ) else {
            return Ok(None);
        };
        let mut structure = ChargedList::within(self.memory);
        for sector in [&directory, &mini_fat, &mini_stream]
            .into_iter()
            .flat_map(ChargedList::as_slice)
        {
            if !structure.pushed(*sector) {
                return Ok(None);
            }
        }
        structure.sort_by_key(|sector| *sector);
        if !self.tables_left_behind_added(&mut structure, fat, directory.as_slice())? {
            return Ok(None);
        }
        structure.sort_by_key(|sector| *sector);
        let mut in_use = ChargedList::within(self.memory);
        for (sector, next) in (0u32..).zip(fat) {
            if is_used(*next)
                && structure.as_slice().binary_search(&sector).is_err()
                && !self.joined(&mut in_use, sector, 0, self.geometry.sector_bytes())
            {
                return Ok(None);
            }
        }
        let Some(mini_entries) = self.entries_of(mini_fat.as_slice())? else {
            return Ok(None);
        };
        let mini_bytes = self.geometry.mini_sector_bytes();
        let minis_in_a_sector = usize::try_from(
            self.geometry
                .sector_bytes()
                .checked_div(mini_bytes)
                .unwrap_or(1),
        )
        .unwrap_or(1);
        let in_their_sectors = mini_entries
            .as_slice()
            .chunks(minis_in_a_sector.max(1))
            .zip(mini_stream.as_slice());
        for (minis, sector) in in_their_sectors {
            for (within, next) in (0u64..).zip(minis) {
                let into = within.saturating_mul(mini_bytes);
                if is_used(*next) && !self.joined(&mut in_use, *sector, into, mini_bytes) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(in_use))
    }

    fn states_what_is_in_use(&self, fat_sectors: &[u32]) -> bool {
        let sector_bytes = self.geometry.sector_bytes();
        let every_table_is_there = fat_sectors.iter().all(|sector| {
            self.window(*sector, 0, sector_bytes)
                .is_some_and(|window| window.length == sector_bytes)
        });
        self.geometry.mini_stream_cutoff == MINI_STREAM_CUTOFF
            && u32::try_from(fat_sectors.len()).ok() == Some(self.geometry.fat_sector_count)
            && every_table_is_there
    }

    const fn everything_after_the_header(&self) -> ObjectWindow {
        let offset = self.geometry.data_start();
        ObjectWindow {
            offset,
            length: self.geometry.document_length.saturating_sub(offset),
        }
    }

    fn tables_left_behind_added(
        &self,
        structure: &mut ChargedList<u32>,
        fat: &[u32],
        directory: &[u32],
    ) -> Result<bool, InputError> {
        let mut led_to = ChargedList::within(self.memory);
        for next in fat {
            if *next < HIGHEST_SECTOR && !led_to.pushed(*next) {
                return Ok(false);
            }
        }
        for sector in directory {
            let bytes = self.sector(*sector)?;
            let (entries, _) = bytes.as_chunks::<DIRECTORY_ENTRY_BYTES>();
            for entry in entries {
                if !led_to.pushed(Fields::of(entry).u32_at(ENTRY_START_AT)) {
                    return Ok(false);
                }
            }
        }
        led_to.sort_by_key(|sector| *sector);
        for (sector, next) in (0u32..).zip(fat) {
            let nothing_leads_to_it = is_used(*next)
                && led_to.as_slice().binary_search(&sector).is_err()
                && structure.as_slice().binary_search(&sector).is_err();
            if !nothing_leads_to_it {
                continue;
            }
            let Some(chain) = self.chain(fat, sector) else {
                return Ok(false);
            };
            if self.reads_as_a_table(chain.as_slice(), fat.len())? {
                for left_behind in chain.as_slice() {
                    if !structure.pushed(*left_behind) {
                        return Ok(false);
                    }
                }
                structure.sort_by_key(|sector| *sector);
            }
        }
        Ok(true)
    }

    fn reads_as_a_table(&self, chain: &[u32], entries: usize) -> Result<bool, InputError> {
        for sector in chain {
            let bytes = self.sector(*sector)?;
            let (words, _) = bytes.as_chunks::<4>();
            let is_a_table = words.iter().all(|word| {
                let next = u32::from_le_bytes(*word);
                next >= HIGHEST_SECTOR || usize::try_from(next).is_ok_and(|next| next < entries)
            });
            if !is_a_table {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn fat_sectors(&self) -> Result<Option<ChargedList<u32>>, InputError> {
        let mut found = ChargedList::within(self.memory);
        let most = self.geometry.fat_sector_count.min(self.sectors_present());
        let named = |found: &ChargedList<u32>| u32::try_from(found.len()).unwrap_or(u32::MAX);
        for sector in self.geometry.header_fat_sectors {
            if named(&found) < most && !found.pushed(u32::from_ne_bytes(sector.0.to_ne_bytes())) {
                return Ok(None);
            }
        }
        let mut table = u32::from_ne_bytes(self.geometry.first_difat_sector.0.to_ne_bytes());
        while named(&found) < most && table <= HIGHEST_SECTOR {
            let mut entries = ChargedList::within(self.memory);
            if !self.entries_added(&mut entries, table)? {
                return Ok(None);
            }
            let Some((next, listed)) = entries.as_slice().split_last() else {
                break;
            };
            for sector in listed {
                if named(&found) < most && !found.pushed(*sector) {
                    return Ok(None);
                }
            }
            table = *next;
        }
        Ok(Some(found))
    }

    fn entries_of(&self, sectors: &[u32]) -> Result<Option<ChargedList<u32>>, InputError> {
        let mut entries = ChargedList::within(self.memory);
        for sector in sectors {
            if !self.entries_added(&mut entries, *sector)? {
                return Ok(None);
            }
        }
        Ok(Some(entries))
    }

    fn entries_added(
        &self,
        entries: &mut ChargedList<u32>,
        sector: u32,
    ) -> Result<bool, InputError> {
        let bytes = self.sector(sector)?;
        let (words, _) = bytes.as_chunks::<4>();
        Ok(words
            .iter()
            .all(|word| entries.pushed(u32::from_le_bytes(*word))))
    }

    fn chain(&self, fat: &[u32], start: u32) -> Option<ChargedList<u32>> {
        let mut chain = ChargedList::within(self.memory);
        let mut at = start;
        while at <= HIGHEST_SECTOR && chain.len() < fat.len() {
            if !chain.pushed(at) {
                return None;
            }
            at = usize::try_from(at)
                .ok()
                .and_then(|at| fat.get(at))
                .copied()
                .unwrap_or(END_OF_CHAIN);
        }
        Some(chain)
    }

    fn sectors_present(&self) -> u32 {
        let sectors = self
            .geometry
            .document_length
            .checked_shr(self.geometry.sector_shift)
            .unwrap_or(0)
            .saturating_add(1);
        u32::try_from(sectors).unwrap_or(u32::MAX)
    }

    fn window(&self, sector: u32, into: u64, length: u64) -> Option<ObjectWindow> {
        let offset = u64::from(sector)
            .checked_mul(self.geometry.sector_bytes())?
            .checked_add(self.geometry.data_start())?
            .checked_add(into)?;
        let present = self.geometry.document_length.checked_sub(offset)?;
        (present > 0).then(|| ObjectWindow {
            offset,
            length: length.min(present),
        })
    }

    fn sector(&self, sector: u32) -> Result<Vec<u8>, InputError> {
        let Some(window) = self.window(sector, 0, self.geometry.sector_bytes()) else {
            return Ok(Vec::new());
        };
        self.document.work().charge_within_the_budget(1)?;
        let mut bytes = vec![0u8; usize::try_from(window.length).unwrap_or(0)];
        self.document.read_again_at(window.offset, &mut bytes)?;
        Ok(bytes)
    }

    fn field_of_sector(&self, sector: u32, at: u64) -> Result<Option<u32>, InputError> {
        let Some(window) = self
            .window(sector, at, ENTRY_BYTES)
            .filter(|window| window.length == ENTRY_BYTES)
        else {
            return Ok(None);
        };
        let mut field = [0u8; 4];
        self.document.read_again_at(window.offset, &mut field)?;
        Ok(Some(Fields::of(&field).u32_at(0)))
    }

    fn joined(
        &self,
        in_use: &mut ChargedList<ObjectWindow>,
        sector: u32,
        into: u64,
        length: u64,
    ) -> bool {
        let Some(window) = self.window(sector, into, length) else {
            return true;
        };
        if let Some(last) = in_use.last_mut()
            && last.offset.saturating_add(last.length) == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return true;
        }
        in_use.pushed(window)
    }
}

const fn is_used(next: u32) -> bool {
    next < HIGHEST_SECTOR || next == END_OF_CHAIN
}
