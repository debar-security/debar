use debar_platform::input::InputError;

use crate::install_shield::read_ahead::ReadAhead;
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

pub const CABINET_MARK: &[u8] = b"ISc(";
pub const COMMON_HEADER_BYTES: u64 = 20;
const MAGIC: u32 = 0x2863_5349;
const VERSION_AT: usize = 4;
const TABLES_AT: usize = 12;
const TABLES_LENGTH_AT: usize = 16;
const TABLES_BYTES: u64 = 0x30;
const FILE_TABLE_AT: usize = 0x0c;
const FILE_TABLE_LENGTH_AT: u64 = 0x14;
const FILE_TABLE_LENGTH_BYTES: u64 = 4;
const DIRECTORY_COUNT_AT: usize = 0x1c;
const FILE_COUNT_AT: usize = 0x28;
const FILE_RECORDS_AT: usize = 0x2c;
const OLDEST_VERSION_WITH_RECORDS: u32 = 6;
const OLDEST_VERSION_WITH_WIDE_NAMES: u32 = 17;
const LONGEST_NAME_BYTES: u64 = 522;
pub const NAME_AT_IN_A_RECORD: usize = 58;
const POINTER_BYTES: u64 = 4;
const POINTED_AT_BYTES: u64 = 0x3a;
const RECORD_BYTES: u64 = 0x57;
const READ_AT_ONCE: u64 = 8192;
const UNITS_FOR_A_FILE: u64 = 24;
const SPLIT: u16 = 1;
const SCRAMBLED: u16 = 2;
const COMPRESSED: u16 = 4;
const LINKED_TO_THE_PREVIOUS: u8 = 1;

pub fn major_version(version: u32) -> u32 {
    match version >> 24 {
        1 => (version >> 12) & 0xf,
        2 | 4 => (version & 0xffff).checked_div(100).unwrap_or(0),
        _ => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    PointedAt,
    InRecords,
}

impl Generation {
    pub fn of_the_version(version: u32) -> Self {
        if major_version(version) < OLDEST_VERSION_WITH_RECORDS {
            Self::PointedAt
        } else {
            Self::InRecords
        }
    }
}

const HIGHEST_FAMILY_OF_VERSIONS: u32 = 15;
const HIGHEST_MAJOR_VERSION_IN_USE: u32 = 99;

fn is_in_use(version: u32) -> bool {
    matches!(version >> 16, 0x100 | 0x200 | 0x400)
        && major_version(version) <= HIGHEST_MAJOR_VERSION_IN_USE
        && (version >> 24 == 1 || major_version(version) > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommonHeader {
    pub generation: Generation,
    pub tables: Option<u64>,
    pub tables_length: u64,
    pub names_are_wide: bool,
    pub is_of_a_known_version: bool,
    pub is_of_a_version_in_use: bool,
}

impl CommonHeader {
    pub fn length_of_all_its_tables(
        &self,
        object: &Object<'_>,
        cabinet: ObjectWindow,
    ) -> Result<u64, InputError> {
        let Some(tables_at) = self.tables else {
            return Ok(0);
        };
        let at = tables_at.saturating_add(FILE_TABLE_LENGTH_AT);
        if FILE_TABLE_LENGTH_BYTES > cabinet.length.saturating_sub(at) {
            return Ok(self.tables_length);
        }
        let file_table = read_within(
            object,
            cabinet.offset.saturating_add(at),
            FILE_TABLE_LENGTH_BYTES,
        )?
        .map_or(0, |bytes| u64::from(Fields::of(&bytes).u32_at(0)));
        Ok(self.tables_length.saturating_add(file_table))
    }
}

pub fn common_header(bytes: &[u8]) -> Option<CommonHeader> {
    let fields = Fields::of(bytes);
    let tables_at = u64::from(fields.u32_at(TABLES_AT));
    (fields.u32_at(0) == MAGIC).then(|| CommonHeader {
        generation: Generation::of_the_version(fields.u32_at(VERSION_AT)),
        tables: (tables_at >= COMMON_HEADER_BYTES && fields.u32_at(TABLES_LENGTH_AT) != 0)
            .then_some(tables_at),
        tables_length: u64::from(fields.u32_at(TABLES_LENGTH_AT)),
        names_are_wide: major_version(fields.u32_at(VERSION_AT)) >= OLDEST_VERSION_WITH_WIDE_NAMES,
        is_of_a_known_version: fields.u32_at(VERSION_AT) >> 24 <= HIGHEST_FAMILY_OF_VERSIONS,
        is_of_a_version_in_use: is_in_use(fields.u32_at(VERSION_AT)),
    })
}

pub fn starts_like_a_cabinet(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
    if window.length < COMMON_HEADER_BYTES {
        return Ok(false);
    }
    let start = read_within(object, window.offset, COMMON_HEADER_BYTES)?;
    Ok(start
        .and_then(|start| common_header(&start))
        .is_some_and(|header| header.is_of_a_known_version))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedFile {
    pub index: u32,
    pub is_split: bool,
    pub is_scrambled: bool,
    pub is_compressed: bool,
    pub expanded: Option<u64>,
    pub compressed: u64,
    pub data_at: u64,
    pub volume: Option<u32>,
    linked_to: Option<u32>,
}

impl ListedFile {
    pub const fn of_unlisted_data(length: u64) -> Self {
        Self {
            index: 0,
            is_split: false,
            is_scrambled: false,
            is_compressed: true,
            expanded: None,
            compressed: length,
            data_at: 0,
            volume: None,
            linked_to: None,
        }
    }

    pub fn length_in_the_cabinet(&self) -> u64 {
        if self.is_compressed {
            self.compressed
        } else {
            self.expanded.unwrap_or(0)
        }
    }

    pub fn its_sizes_disagree(&self) -> bool {
        !self.is_compressed && self.compressed != 0 && Some(self.compressed) != self.expanded
    }

    fn holds_the_data_of(&self, other: &Self) -> bool {
        self.data_at == other.data_at
            && self.is_compressed == other.is_compressed
            && self.is_scrambled == other.is_scrambled
            && self.volume == other.volume
            && self.length_in_the_cabinet() == other.length_in_the_cabinet()
    }
}

pub enum Listed {
    File(ListedFile),
    WithoutDataOfItsOwn,
    BeyondTheTables,
}

pub struct CabinetTables<'o> {
    pointers: ReadAhead<'o>,
    records: ReadAhead<'o>,
    linked: ReadAhead<'o>,
    header: ObjectWindow,
    pub generation: Generation,
    pointed_from: u64,
    first_at: u64,
    pub count: u32,
    read_up_to: u64,
    last_name_at: u32,
    names_are_wide: bool,
}

impl<'o> CabinetTables<'o> {
    pub fn were_read_with_the_records(&mut self, last_name_at: u32) {
        self.read_up_to = self
            .read_up_to
            .max(place_of_the_record(self.first_at, self.count));
        self.last_name_at = self.last_name_at.max(last_name_at);
    }

    pub fn read_up_to_with_the_last_name(&mut self) -> Result<u64, InputError> {
        let name_at = self
            .pointed_from
            .saturating_add(u64::from(self.last_name_at));
        let length = LONGEST_NAME_BYTES.min(self.header.length.saturating_sub(name_at));
        if self.last_name_at == 0 || length == 0 {
            return Ok(self.read_up_to);
        }
        self.records.charge(UNITS_FOR_A_FILE)?;
        let name =
            in_the_header(&mut self.records, self.header, name_at, length)?.unwrap_or_default();
        let ends_after = if self.names_are_wide {
            name.as_chunks::<2>()
                .0
                .iter()
                .position(|unit| *unit == [0, 0])
                .map(|units| units.saturating_add(1).saturating_mul(2))
        } else {
            name.iter()
                .position(|byte| *byte == 0)
                .map(|bytes| bytes.saturating_add(1))
        };
        Ok(ends_after.map_or(self.read_up_to, |bytes| {
            let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
            self.read_up_to.max(name_at.saturating_add(bytes))
        }))
    }

    fn were_read_up_to(&mut self, at: u64, length: u64) {
        self.read_up_to = self.read_up_to.max(at.saturating_add(length));
    }

    pub fn listed_in(
        object: &Object<'o>,
        header: ObjectWindow,
    ) -> Result<Option<Self>, InputError> {
        let mut records = ReadAhead::of(object.clone(), READ_AT_ONCE);
        if header.length < COMMON_HEADER_BYTES {
            return Ok(None);
        }
        let common = records
            .exactly(header.offset, COMMON_HEADER_BYTES)?
            .and_then(common_header);
        let Some(CommonHeader {
            generation,
            names_are_wide,
            tables: Some(tables_at),
            ..
        }) = common
        else {
            return Ok(None);
        };
        if TABLES_BYTES > header.length.saturating_sub(tables_at) {
            return Ok(None);
        }
        let Some(tables) =
            records.exactly(header.offset.saturating_add(tables_at), TABLES_BYTES)?
        else {
            return Ok(None);
        };
        let fields = Fields::of(tables);
        let file_table_at = tables_at.saturating_add(u64::from(fields.u32_at(FILE_TABLE_AT)));
        let first_at = match generation {
            Generation::PointedAt => file_table_at.saturating_add(
                u64::from(fields.u32_at(DIRECTORY_COUNT_AT)).saturating_mul(POINTER_BYTES),
            ),
            Generation::InRecords => {
                file_table_at.saturating_add(u64::from(fields.u32_at(FILE_RECORDS_AT)))
            }
        };
        let count = fields.u32_at(FILE_COUNT_AT);
        Ok(Some(Self {
            pointers: ReadAhead::of(object.clone(), READ_AT_ONCE),
            linked: ReadAhead::of(object.clone(), RECORD_BYTES),
            records,
            header,
            generation,
            pointed_from: file_table_at,
            first_at,
            count,
            read_up_to: tables_at.saturating_add(TABLES_BYTES),
            last_name_at: 0,
            names_are_wide,
        }))
    }

    pub fn file(&mut self, index: u32) -> Result<Listed, InputError> {
        self.records.charge(UNITS_FOR_A_FILE)?;
        match self.generation {
            Generation::PointedAt => self.file_pointed_at(index),
            Generation::InRecords => self.file_in_the_records(index),
        }
    }

    fn file_pointed_at(&mut self, index: u32) -> Result<Listed, InputError> {
        let pointer_at = self
            .first_at
            .saturating_add(u64::from(index).saturating_mul(POINTER_BYTES));
        let Some(pointer) =
            in_the_header(&mut self.pointers, self.header, pointer_at, POINTER_BYTES)?
        else {
            return Ok(Listed::BeyondTheTables);
        };
        let at = self
            .pointed_from
            .saturating_add(u64::from(Fields::of(pointer).u32_at(0)));
        let Some(bytes) = in_the_header(&mut self.records, self.header, at, POINTED_AT_BYTES)?
        else {
            return Ok(Listed::BeyondTheTables);
        };
        let fields = Fields::of(bytes);
        let listed = with_data_of_its_own(file_of(
            index,
            fields.u16_at(8),
            [
                u64::from(fields.u32_at(10)),
                u64::from(fields.u32_at(14)),
                u64::from(fields.u32_at(0x26)),
            ],
            None,
        ));
        let name_at = fields.u32_at(0);
        self.last_name_at = self.last_name_at.max(name_at);
        self.were_read_up_to(pointer_at, POINTER_BYTES);
        self.were_read_up_to(at, POINTED_AT_BYTES);
        Ok(listed)
    }

    fn file_in_the_records(&mut self, index: u32) -> Result<Listed, InputError> {
        let Some(bytes) = in_the_header(
            &mut self.records,
            self.header,
            place_of_the_record(self.first_at, index),
            RECORD_BYTES,
        )?
        else {
            return Ok(Listed::BeyondTheTables);
        };
        let file = file_of_the_record(index, bytes);
        let name_at = Fields::of(bytes).u32_at(NAME_AT_IN_A_RECORD);
        self.last_name_at = self.last_name_at.max(name_at);
        self.were_read_up_to(place_of_the_record(self.first_at, index), RECORD_BYTES);
        if let Some(earlier) = file.linked_to {
            self.linked.charge(UNITS_FOR_A_FILE)?;
            let same = in_the_header(
                &mut self.linked,
                self.header,
                place_of_the_record(self.first_at, earlier),
                RECORD_BYTES,
            )?
            .is_some_and(|bytes| file.holds_the_data_of(&file_of_the_record(earlier, bytes)));
            if same && earlier < index {
                return Ok(Listed::WithoutDataOfItsOwn);
            }
        }
        Ok(with_data_of_its_own(file))
    }
}

fn place_of_the_record(first_at: u64, index: u32) -> u64 {
    first_at.saturating_add(u64::from(index).saturating_mul(RECORD_BYTES))
}

const fn with_data_of_its_own(file: ListedFile) -> Listed {
    if file.data_at == 0
        || matches!(file.expanded, None | Some(0))
        || (file.is_compressed && file.compressed == 0)
    {
        Listed::WithoutDataOfItsOwn
    } else {
        Listed::File(file)
    }
}

const fn file_of(index: u32, flags: u16, sizes: [u64; 3], volume: Option<u32>) -> ListedFile {
    let [expanded, compressed, data_at] = sizes;
    ListedFile {
        index,
        is_split: flags & SPLIT != 0,
        is_scrambled: flags & SCRAMBLED != 0,
        is_compressed: flags & COMPRESSED != 0,
        expanded: Some(expanded),
        compressed,
        data_at,
        volume,
        linked_to: None,
    }
}

fn file_of_the_record(index: u32, bytes: &[u8]) -> ListedFile {
    let fields = Fields::of(bytes);
    let link_flags = bytes.get(84).copied().unwrap_or(0);
    ListedFile {
        linked_to: (link_flags & LINKED_TO_THE_PREVIOUS != 0).then(|| fields.u32_at(76)),
        ..file_of(
            index,
            fields.u16_at(0),
            [
                long_at(&fields, 2),
                long_at(&fields, 10),
                long_at(&fields, 18),
            ],
            Some(u32::from(fields.u16_at(85))),
        )
    }
}

pub fn long_at(fields: &Fields<'_>, at: usize) -> u64 {
    u64::from(fields.u32_at(at)) | (u64::from(fields.u32_at(at.saturating_add(4))) << 32)
}

fn in_the_header<'a>(
    ahead: &'a mut ReadAhead<'_>,
    header: ObjectWindow,
    at: u64,
    length: u64,
) -> Result<Option<&'a [u8]>, InputError> {
    if length > header.length.saturating_sub(at) {
        return Ok(None);
    }
    ahead.exactly(header.offset.saturating_add(at), length)
}
