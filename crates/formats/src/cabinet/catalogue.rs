use debar_platform::input::{InputError, ObjectBytes};

use crate::cabinet::data_blocks::BlockLayout;
use crate::cabinet::lzx_window::LzxWindow;
use crate::cabinet::quantum_window::QuantumWindow;
use crate::little_endian::Fields;
use crate::object::Object;

const SIGNATURE: u32 = u32::from_le_bytes(*b"MSCF");
const HEADER_BYTES: usize = 36;
const RESERVE_SIZES_BYTES: usize = 4;
const FOLDER_BYTES: usize = 8;
const FILE_BYTES: usize = 16;
const RECORDS_A_COUNT_FIELD_HOLDS: usize = 1 << 16;
pub const CATALOGUE_HELD_BYTES: usize = RECORDS_A_COUNT_FIELD_HOLDS
    * (size_of::<Folder>() + size_of::<CabinetFile>() + size_of::<u64>());
const CABINET_LENGTH_AT: usize = 8;
const RESERVED_AT: [usize; 3] = [4, 12, 20];
const FILES_AT: usize = 16;
const VERSION_AT: usize = 24;
const VERSION_ENDS_AT: usize = 26;
const VERSION: u16 = 0x0103;
const FOLDER_COUNT_AT: usize = 26;
const FILE_COUNT_AT: usize = 28;
const FLAGS_AT: usize = 30;
const HEADER_RESERVE_AT: usize = 0;
const FOLDER_RESERVE_AT: usize = 2;
const DATA_RESERVE_AT: usize = 3;
const FOLDER_DATA_AT: usize = 0;
const FOLDER_BLOCK_COUNT_AT: usize = 4;
const FOLDER_COMPRESSION_AT: usize = 6;
const FILE_LENGTH_AT: usize = 0;
const FILE_OFFSET_AT: usize = 4;
const FILE_FOLDER_AT: usize = 8;
const PREVIOUS_CABINET: u16 = 0x0001;
const NEXT_CABINET: u16 = 0x0002;
const RESERVE_PRESENT: u16 = 0x0004;
const CONTINUED_FROM_PREVIOUS: u16 = 0xfffd;
const CONTINUED_TO_NEXT: u16 = 0xfffe;
const CONTINUED_BOTH_WAYS: u16 = 0xffff;
const LONGEST_STRING_READ: usize = 256;
const HEADER_CHUNK_BYTES: u64 = 64 * 1024;
const COMPRESSION_METHOD_MASK: u16 = 0x000f;
const COMPRESSION_WINDOW_SHIFT: u16 = 8;
const COMPRESSION_WINDOW_MASK: u16 = 0x001f;
const STORED: u16 = 0;
const MSZIP: u16 = 1;
const QUANTUM: u16 = 2;
const LZX: u16 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    Salvaged,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    pub declared_length: u32,
    pub data_reserve: u8,
    pub folders: Vec<Folder>,
    pub files: Vec<CabinetFile>,
    pub files_passed_over: bool,
    pub files_are_where_the_header_says: bool,
    pub tables_end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Folder {
    pub data_at: u64,
    pub blocks: u16,
    pub compression: Compression,
    pub continued_from_before: bool,
}

impl Folder {
    pub const fn layout(&self, reserve: u8) -> BlockLayout {
        BlockLayout {
            data_at: self.data_at,
            blocks: self.blocks,
            reserve,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Stored,
    Mszip,
    Quantum(QuantumWindow),
    Lzx(LzxWindow),
    Unreadable,
}

impl Compression {
    fn of(field: u16) -> Self {
        let window = (field >> COMPRESSION_WINDOW_SHIFT) & COMPRESSION_WINDOW_MASK;
        match field & COMPRESSION_METHOD_MASK {
            STORED => Self::Stored,
            MSZIP => Self::Mszip,
            QUANTUM => QuantumWindow::of(window).map_or(Self::Unreadable, Self::Quantum),
            LZX => LzxWindow::of(window).map_or(Self::Unreadable, Self::Lzx),
            _ => Self::Unreadable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CabinetFile {
    pub length: u32,
    pub offset: u32,
    pub folder: u16,
    pub name_at: u64,
    pub name_length: u8,
}

impl Catalogue {
    pub fn declares_room_for_its_header(&self) -> bool {
        usize::try_from(self.declared_length).is_ok_and(|declared| declared >= HEADER_BYTES)
    }
}

pub fn starts_as_a_cabinet(object: &Object<'_>) -> Result<bool, InputError> {
    let mut header = [0u8; VERSION_ENDS_AT];
    if HeaderReader::new(object).read(&mut header)? != VERSION_ENDS_AT {
        return Ok(false);
    }
    let fields = Fields::of(&header);
    Ok(fields.u32_at(0) == SIGNATURE
        && RESERVED_AT.iter().all(|at| fields.u32_at(*at) == 0)
        && fields.u16_at(VERSION_AT) == VERSION)
}

pub fn catalogue(cabinet: &Object<'_>, damage: Damage) -> Result<Option<Catalogue>, InputError> {
    let mut reader = HeaderReader::new(cabinet);
    let mut header = [0u8; HEADER_BYTES];
    if reader.read(&mut header)? != HEADER_BYTES {
        return Ok(None);
    }
    let fields = Fields::of(&header);
    if fields.u32_at(0) != SIGNATURE {
        return Ok(None);
    }
    let folder_count = fields.u16_at(FOLDER_COUNT_AT);
    let file_count = fields.u16_at(FILE_COUNT_AT);
    if folder_count == 0 || file_count == 0 {
        return Ok(None);
    }
    let flags = fields.u16_at(FLAGS_AT);
    let mut folder_reserve = 0u8;
    let mut data_reserve = 0u8;
    if flags & RESERVE_PRESENT != 0 {
        let mut sizes = [0u8; RESERVE_SIZES_BYTES];
        if reader.read(&mut sizes)? != RESERVE_SIZES_BYTES {
            return Ok(None);
        }
        let sizes_fields = Fields::of(&sizes);
        let header_reserve = sizes_fields.u16_at(HEADER_RESERVE_AT);
        folder_reserve = sizes.get(FOLDER_RESERVE_AT).copied().unwrap_or(0);
        data_reserve = sizes.get(DATA_RESERVE_AT).copied().unwrap_or(0);
        if header_reserve != 0 && !reader.skip(u64::from(header_reserve)) {
            return Ok(None);
        }
    }
    for (flag, strings) in [(PREVIOUS_CABINET, 2), (NEXT_CABINET, 2)] {
        if flags & flag == 0 {
            continue;
        }
        for permit_empty in [false, true].into_iter().take(strings) {
            if reader.string(permit_empty)?.is_none() {
                return Ok(None);
            }
        }
    }
    let mut folders = Vec::new();
    for _ in 0..folder_count {
        let mut record = [0u8; FOLDER_BYTES];
        if reader.read(&mut record)? != FOLDER_BYTES {
            return Ok(None);
        }
        if folder_reserve != 0 && !reader.skip(u64::from(folder_reserve)) {
            return Ok(None);
        }
        let record = Fields::of(&record);
        folders.push(Folder {
            data_at: u64::from(record.u32_at(FOLDER_DATA_AT)),
            blocks: record.u16_at(FOLDER_BLOCK_COUNT_AT),
            compression: Compression::of(record.u16_at(FOLDER_COMPRESSION_AT)),
            continued_from_before: false,
        });
    }
    let files_are_where_the_header_says = reader.position == u64::from(fields.u32_at(FILES_AT));
    let mut files = Vec::new();
    let mut files_passed_over = false;
    for _ in 0..file_count {
        let mut record = [0u8; FILE_BYTES];
        if reader.read(&mut record)? != FILE_BYTES {
            return Ok(None);
        }
        let record = Fields::of(&record);
        let folder = folder_of(record.u16_at(FILE_FOLDER_AT), &mut folders);
        let name_at = reader.position;
        let name = reader.string(false)?;
        let (Some(folder), Some(name_length)) = (folder, name) else {
            match damage {
                Damage::Salvaged => {
                    files_passed_over = true;
                    continue;
                }
                Damage::Refused => return Ok(None),
            }
        };
        files.push(CabinetFile {
            length: record.u32_at(FILE_LENGTH_AT),
            offset: record.u32_at(FILE_OFFSET_AT),
            folder,
            name_at,
            name_length,
        });
    }
    if files.is_empty() {
        return Ok(None);
    }
    Ok(Some(Catalogue {
        declared_length: fields.u32_at(CABINET_LENGTH_AT),
        data_reserve,
        folders,
        files,
        files_passed_over,
        files_are_where_the_header_says,
        tables_end: reader.position,
    }))
}

fn folder_of(index: u16, folders: &mut [Folder]) -> Option<u16> {
    match index {
        CONTINUED_TO_NEXT => u16::try_from(folders.len().checked_sub(1)?).ok(),
        CONTINUED_FROM_PREVIOUS | CONTINUED_BOTH_WAYS => {
            folders.first_mut()?.continued_from_before = true;
            Some(0)
        }
        index => usize::from(index).lt(&folders.len()).then_some(index),
    }
}

impl CabinetFile {
    pub fn name(&self, cabinet: &Object<'_>) -> Result<Vec<u8>, InputError> {
        let mut name = vec![0u8; usize::from(self.name_length)];
        cabinet.read_at(self.name_at, &mut name)?;
        Ok(name)
    }
}

struct HeaderReader<'c, 'o> {
    cabinet: &'c Object<'o>,
    position: u64,
    chunk: Vec<u8>,
    chunk_at: u64,
}

impl<'c, 'o> HeaderReader<'c, 'o> {
    const fn new(cabinet: &'c Object<'o>) -> Self {
        Self {
            cabinet,
            position: 0,
            chunk: Vec::new(),
            chunk_at: 0,
        }
    }

    fn read(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let Some(held) = self.held_from(self.position)? else {
                break;
            };
            let taken = held.len().min(rest.len());
            if let (Some(to), Some(from)) = (rest.get_mut(..taken), held.get(..taken)) {
                to.copy_from_slice(from);
            }
            filled = filled.saturating_add(taken);
            self.position = self
                .position
                .saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        }
        Ok(filled)
    }

    fn held_from(&mut self, offset: u64) -> Result<Option<&[u8]>, InputError> {
        let chunk_end = self
            .chunk_at
            .saturating_add(u64::try_from(self.chunk.len()).unwrap_or(u64::MAX));
        if offset < self.chunk_at || offset >= chunk_end {
            let length = self.cabinet.length();
            if offset >= length {
                return Ok(None);
            }
            let take = length.saturating_sub(offset).min(HEADER_CHUNK_BYTES);
            self.chunk.resize(usize::try_from(take).unwrap_or(0), 0);
            self.cabinet.read_at(offset, &mut self.chunk)?;
            self.chunk_at = offset;
        }
        let from = usize::try_from(offset.saturating_sub(self.chunk_at)).unwrap_or(usize::MAX);
        Ok(self.chunk.get(from..))
    }

    fn skip(&mut self, count: u64) -> bool {
        match self.position.checked_add(count) {
            Some(to) if to <= self.cabinet.length() => {
                self.position = to;
                true
            }
            _ => false,
        }
    }

    fn string(&mut self, permit_empty: bool) -> Result<Option<u8>, InputError> {
        let start = self.position;
        let mut read = [0u8; LONGEST_STRING_READ];
        let count = self.read(&mut read)?;
        let Some(length) = read.get(..count).and_then(|read| memchr::memchr(0, read)) else {
            return Ok(None);
        };
        if length == 0 && !permit_empty {
            return Ok(None);
        }
        self.position = start.saturating_add(u64::try_from(length).unwrap_or(0).saturating_add(1));
        Ok(u8::try_from(length).ok())
    }
}
