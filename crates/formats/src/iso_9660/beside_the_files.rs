use debar_platform::input::{InputError, ObjectBytes as _};

use crate::iso_9660::directory_records::DirectoryRecord;
use crate::iso_9660::files_listed::FilesListed;
use crate::iso_9660::placement::{DESCRIPTOR_BYTES, Descriptor};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::strided_bytes::Strided;

const VERSION_OF_THE_WRITER: &[u8] = b"MKI ";
const DATE_BEFORE_THE_WRITER: &[u8] = b"INFO ";
const WRITER_BEHIND_A_DATE: &[u8] = b"libarchive ";
const WRITER_BEHIND_A_DATE_AT: usize = 30;
const CHECKSUM_TAG: &[u8] = b"libisofs_";
const CHECKSUM_TAG_OF_THE_WHOLE: &[u8] = b"libisofs_checksum_tag_v1 ";
const PLACE_OF_THIS_TAG: &[u8] = b" pos=";
const PLACE_OF_THE_NEXT_TAG: &[u8] = b" next=";
const CHECKSUM_TAGS_OF_A_SESSION: usize = 3;
const CHECKSUM_BYTES: u64 = 16;
const CHECKSUMS_BESIDE_THOSE_OF_FILES: u64 = 2;
const PARTITION_TABLE_MARK: &[u8] = b"EFI PART";
const PARTITION_SECTOR: u64 = 512;
const PARTITION_SECTOR_BYTES: usize = 512;
const OWN_SECTOR_AT: usize = 24;
const ENTRIES_START_AT: usize = 72;
const ENTRY_COUNT_AT: usize = 80;
const ENTRY_BYTES_AT: usize = 84;
const LARGEST_PARTITION_ENTRIES: u64 = 32 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct DescriptorsRead {
    pub volume: Volume,
    pub from_sector: u64,
    pub ended_at: u64,
}

impl DescriptorsRead {
    pub fn what_writers_leave_beside_them(
        &self,
        files: &FilesListed,
        records_seen: u64,
        object: &Object<'_>,
    ) -> Result<Vec<Strided>, InputError> {
        let mut left = Vec::new();
        left.extend(self.system_area(object)?);
        self.add_the_notes_of_the_writer(&mut left, files, records_seen, object)?;
        Ok(left)
    }

    pub fn system_area(&self, object: &Object<'_>) -> Result<Option<Strided>, InputError> {
        let first = self
            .from_sector
            .saturating_sub(SYSTEM_AREA_SECTORS)
            .max(self.volume.sectors_before_the_object);
        let mut filled: Option<(u64, u64)> = None;
        for sector in first..self.from_sector {
            let Some(bytes) = Descriptor::read(object, &self.volume, sector)? else {
                return Ok(None);
            };
            if begins_like_a_directory(&bytes.0) {
                return Ok(None);
            }
            if bytes.is_of_the_standard() {
                filled = None;
            } else if !bytes.is_blank() {
                filled = Some((filled.map_or(sector, |(from, _)| from), sector));
            }
        }
        Ok(filled
            .map(|(from, last)| self.sectors(from, last.saturating_add(1).saturating_sub(from))))
    }

    fn sectors(&self, from: u64, count: u64) -> Strided {
        self.volume.run_from(
            from.saturating_mul(SECTOR_DATA_BYTES),
            count.saturating_mul(SECTOR_DATA_BYTES),
        )
    }

    fn add_the_notes_of_the_writer(
        &self,
        left: &mut Vec<Strided>,
        files: &FilesListed,
        records_seen: u64,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let mut sector = self.ended_at;
        for _ in 0..CHECKSUM_TAGS_OF_A_SESSION {
            let Some(note) = Descriptor::read(object, &self.volume, sector)? else {
                return Ok(());
            };
            if names_the_version_of_its_writer(&note.0) {
                left.push(self.sectors(sector, 1));
                return Ok(());
            }
            if !note.0.starts_with(CHECKSUM_TAG)
                || number_after(PLACE_OF_THIS_TAG, &note.0) != Some(sector)
            {
                return Ok(());
            }
            left.push(self.sectors(sector, 1));
            if note.0.starts_with(CHECKSUM_TAG_OF_THE_WHOLE) {
                left.extend(self.checksums_before(sector, files, records_seen, object)?);
                return Ok(());
            }
            let Some(next) = number_after(PLACE_OF_THE_NEXT_TAG, &note.0) else {
                return Ok(());
            };
            sector = next;
        }
        Ok(())
    }

    fn checksums_before(
        &self,
        tag: u64,
        files: &FilesListed,
        records_seen: u64,
        object: &Object<'_>,
    ) -> Result<Option<Strided>, InputError> {
        let most = records_seen
            .saturating_add(CHECKSUMS_BESIDE_THOSE_OF_FILES)
            .saturating_mul(CHECKSUM_BYTES)
            .div_ceil(SECTOR_DATA_BYTES);
        let tag_at = self.volume.sector_at(tag);
        let first = files
            .end_of_the_last_starting_before(tag_at)
            .and_then(|end| end.checked_sub(self.volume.starts_at))
            .map(|end| {
                end.div_ceil(self.volume.sector_bytes.max(1))
                    .saturating_add(self.volume.sectors_before_the_object)
            });
        let Some(first) = first.filter(|first| *first < tag && tag.saturating_sub(*first) <= most)
        else {
            return Ok(None);
        };
        for sector in first..tag {
            let bytes = Descriptor::read(object, &self.volume, sector)?;
            if bytes.is_none_or(|bytes| begins_like_a_directory(&bytes.0)) {
                return Ok(None);
            }
        }
        Ok(Some(self.sectors(first, tag.saturating_sub(first))))
    }
}

pub fn second_partition_table_of(object: &Object<'_>) -> Result<Vec<Strided>, InputError> {
    let Some(header_at) = object.length().checked_sub(PARTITION_SECTOR) else {
        return Ok(Vec::new());
    };
    let mut header = [0u8; PARTITION_SECTOR_BYTES];
    object.read_at(header_at, &mut header)?;
    let fields = Fields::of(&header);
    let is_one = header.starts_with(PARTITION_TABLE_MARK)
        && fields.u64_at(OWN_SECTOR_AT).checked_mul(PARTITION_SECTOR) == Some(header_at);
    if !is_one {
        return Ok(Vec::new());
    }
    let entries = ObjectWindow {
        offset: fields
            .u64_at(ENTRIES_START_AT)
            .saturating_mul(PARTITION_SECTOR),
        length: u64::from(fields.u32_at(ENTRY_COUNT_AT))
            .saturating_mul(u64::from(fields.u32_at(ENTRY_BYTES_AT))),
    };
    let mut tables = vec![Strided::contiguous(ObjectWindow {
        offset: header_at,
        length: PARTITION_SECTOR,
    })];
    if entries.length > 0
        && entries.length <= LARGEST_PARTITION_ENTRIES
        && entries.end() <= header_at
    {
        tables.push(Strided::contiguous(entries));
    }
    Ok(tables)
}

fn names_the_version_of_its_writer(sector: &[u8; DESCRIPTOR_BYTES]) -> bool {
    let is_dated = sector.starts_with(DATE_BEFORE_THE_WRITER);
    let behind_the_date = sector.get(WRITER_BEHIND_A_DATE_AT..).unwrap_or_default();
    sector.starts_with(VERSION_OF_THE_WRITER)
        || is_dated && behind_the_date.starts_with(WRITER_BEHIND_A_DATE)
}

fn begins_like_a_directory(sector: &[u8; DESCRIPTOR_BYTES]) -> bool {
    let first = DirectoryRecord::at_the_start_of(sector);
    first.names_itself() && first.length_fits()
}

fn number_after(named: &[u8], text: &[u8]) -> Option<u64> {
    let at = text
        .windows(named.len())
        .position(|bytes| bytes == named)?
        .checked_add(named.len())?;
    let digits = text.get(at..)?;
    let length = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    std::str::from_utf8(digits.get(..length)?)
        .ok()?
        .parse()
        .ok()
}
