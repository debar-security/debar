use debar_platform::input::{InputError, ObjectBytes};

use crate::cabinet::data_blocks::BlockLayout;
use crate::cabinet::quantum_window::QuantumWindow;
use crate::charged_list::ChargedList;
use crate::context::LARGEST_OBJECT_LEFT_UNSCANNED;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::Fields;
use crate::lzx::LzxWindow;
use crate::object::Object;

const SIGNATURE: u32 = u32::from_le_bytes(*b"MSCF");
const HEADER_BYTES: usize = 36;
const RESERVE_SIZES_BYTES: usize = 4;
const FOLDER_BYTES: usize = 8;
const FILE_BYTES: usize = 16;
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
pub enum CatalogueHeld {
    Whole,
    AsFarAsItsMemoryLet,
}

pub struct Catalogue {
    pub declared_length: u32,
    pub data_reserve: u8,
    pub folders: ChargedList<Folder>,
    pub files: ChargedList<CabinetFile>,
    pub first_folder_continued_from_before: bool,
    pub files_passed_over: bool,
    pub held: CatalogueHeld,
    pub files_are_where_the_header_says: bool,
    pub tables_end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Folder {
    pub read_before_up_to: u64,
    data_at: u32,
    blocks: u16,
    compression: u16,
}

impl Folder {
    pub fn layout(&self, reserve: u8) -> BlockLayout {
        BlockLayout {
            data_at: u64::from(self.data_at),
            blocks: self.blocks,
            reserve,
        }
    }

    pub fn compression(&self) -> Compression {
        Compression::of(self.compression)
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

fn starts_as_a_cabinet(object: &Object<'_>) -> Result<bool, InputError> {
    let mut header = [0u8; VERSION_ENDS_AT];
    if HeaderReader::new(object).read(&mut header)? != VERSION_ENDS_AT {
        return Ok(false);
    }
    let fields = Fields::of(&header);
    Ok(fields.u32_at(0) == SIGNATURE
        && RESERVED_AT.iter().all(|at| fields.u32_at(*at) == 0)
        && fields.u16_at(VERSION_AT) == VERSION)
}

pub struct Tables<'c, 'o> {
    reader: HeaderReader<'c, 'o>,
    declared_length: u32,
    data_reserve: u8,
    folder_reserve: u8,
    folders: u16,
    folders_left: u16,
    files_left: u16,
    files_at: u32,
}

pub enum Record<T> {
    Read(T),
    Unreadable,
    NoneLeft,
}

pub struct FileRecord {
    pub file: Option<CabinetFile>,
    pub continues_from_before: bool,
}

impl<'c, 'o> Tables<'c, 'o> {
    pub fn of(cabinet: &'c Object<'o>) -> Result<Option<Self>, InputError> {
        let mut reader = HeaderReader::new(cabinet);
        let mut header = [0u8; HEADER_BYTES];
        if reader.read(&mut header)? != HEADER_BYTES {
            return Ok(None);
        }
        let fields = Fields::of(&header);
        if fields.u32_at(0) != SIGNATURE {
            return Ok(None);
        }
        let folders = fields.u16_at(FOLDER_COUNT_AT);
        let files = fields.u16_at(FILE_COUNT_AT);
        if folders == 0 || files == 0 {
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
        Ok(Some(Self {
            reader,
            declared_length: fields.u32_at(CABINET_LENGTH_AT),
            data_reserve,
            folder_reserve,
            folders,
            folders_left: folders,
            files_left: files,
            files_at: fields.u32_at(FILES_AT),
        }))
    }

    pub const fn end(&self) -> u64 {
        self.reader.position
    }

    pub const fn data_reserve(&self) -> u8 {
        self.data_reserve
    }

    fn declares_room_for_its_header(&self) -> bool {
        usize::try_from(self.declared_length).is_ok_and(|declared| declared >= HEADER_BYTES)
    }

    fn declares_bytes_worth_scanning(&self) -> bool {
        u64::from(self.declared_length) > LARGEST_OBJECT_LEFT_UNSCANNED
    }

    pub fn next_folder(&mut self) -> Result<Record<Folder>, InputError> {
        let Some(left) = self.folders_left.checked_sub(1) else {
            return Ok(Record::NoneLeft);
        };
        self.folders_left = left;
        let mut record = [0u8; FOLDER_BYTES];
        if self.reader.read(&mut record)? != FOLDER_BYTES {
            return Ok(Record::Unreadable);
        }
        if self.folder_reserve != 0 && !self.reader.skip(u64::from(self.folder_reserve)) {
            return Ok(Record::Unreadable);
        }
        let record = Fields::of(&record);
        Ok(Record::Read(Folder {
            read_before_up_to: 0,
            data_at: record.u32_at(FOLDER_DATA_AT),
            blocks: record.u16_at(FOLDER_BLOCK_COUNT_AT),
            compression: record.u16_at(FOLDER_COMPRESSION_AT),
        }))
    }

    pub fn next_file(&mut self) -> Result<Record<FileRecord>, InputError> {
        let Some(left) = self.files_left.checked_sub(1) else {
            return Ok(Record::NoneLeft);
        };
        self.files_left = left;
        let mut record = [0u8; FILE_BYTES];
        if self.reader.read(&mut record)? != FILE_BYTES {
            return Ok(Record::Unreadable);
        }
        let record = Fields::of(&record);
        let folder_field = record.u16_at(FILE_FOLDER_AT);
        let name_at = self.reader.position;
        let file = self
            .folder_of(folder_field)
            .zip(self.reader.string(false)?)
            .map(|(folder, name_length)| CabinetFile {
                length: record.u32_at(FILE_LENGTH_AT),
                offset: record.u32_at(FILE_OFFSET_AT),
                folder,
                name_at,
                name_length,
            });
        Ok(Record::Read(FileRecord {
            file,
            continues_from_before: matches!(
                folder_field,
                CONTINUED_FROM_PREVIOUS | CONTINUED_BOTH_WAYS
            ),
        }))
    }

    fn folder_of(&self, field: u16) -> Option<u16> {
        match field {
            CONTINUED_TO_NEXT => self.folders.checked_sub(1),
            CONTINUED_FROM_PREVIOUS | CONTINUED_BOTH_WAYS => Some(0),
            index => (index < self.folders).then_some(index),
        }
    }
}

pub fn catalogue(
    cabinet: &Object<'_>,
    memory: &BoundedMemory,
) -> Result<Option<Catalogue>, InputError> {
    let Some(mut tables) = Tables::of(cabinet)? else {
        return Ok(None);
    };
    let mut catalogue = Catalogue {
        declared_length: tables.declared_length,
        data_reserve: tables.data_reserve,
        folders: ChargedList::within(memory),
        files: ChargedList::within(memory),
        first_folder_continued_from_before: false,
        files_passed_over: false,
        held: CatalogueHeld::Whole,
        files_are_where_the_header_says: false,
        tables_end: 0,
    };
    let mut every_folder_held = true;
    loop {
        match tables.next_folder()? {
            Record::Read(folder) => {
                every_folder_held = every_folder_held && catalogue.folders.pushed(folder);
            }
            Record::Unreadable => return Ok(None),
            Record::NoneLeft => break,
        }
    }
    catalogue.files_are_where_the_header_says =
        tables.reader.position == u64::from(tables.files_at);
    let mut every_file_held = every_folder_held;
    let mut files_of_the_catalogue = false;
    loop {
        let record = match tables.next_file()? {
            Record::Read(record) => record,
            Record::Unreadable => return Ok(None),
            Record::NoneLeft => break,
        };
        catalogue.first_folder_continued_from_before |= record.continues_from_before;
        let Some(file) = record.file else {
            catalogue.files_passed_over = true;
            continue;
        };
        files_of_the_catalogue = true;
        let its_folder_is_held = usize::from(file.folder) < catalogue.folders.len();
        every_file_held = every_file_held && its_folder_is_held;
        if its_folder_is_held && !catalogue.files.pushed(file) {
            every_file_held = false;
        }
    }
    if !every_file_held {
        catalogue.held = CatalogueHeld::AsFarAsItsMemoryLet;
    }
    catalogue.tables_end = tables.reader.position;
    Ok(files_of_the_catalogue.then_some(catalogue))
}

pub enum HeaderAndTables {
    Whole { declared_length: u32 },
    WholeButDeclaredTooShortForItsHeader { declared_length: u32 },
    WholeWithoutALengthOfItsOwn,
    Damaged,
    NoneOfACabinet,
}

pub fn header_and_tables(cabinet: &Object<'_>) -> Result<HeaderAndTables, InputError> {
    if let Some(mut tables) = Tables::of(cabinet)?
        && every_record_is_whole(&mut tables)?
    {
        return Ok(if tables.declared_length == 0 {
            HeaderAndTables::WholeWithoutALengthOfItsOwn
        } else if tables.declares_room_for_its_header() {
            HeaderAndTables::Whole {
                declared_length: tables.declared_length,
            }
        } else if tables.declares_bytes_worth_scanning() {
            HeaderAndTables::WholeButDeclaredTooShortForItsHeader {
                declared_length: tables.declared_length,
            }
        } else {
            HeaderAndTables::Damaged
        });
    }
    Ok(if starts_as_a_cabinet(cabinet)? {
        HeaderAndTables::Damaged
    } else {
        HeaderAndTables::NoneOfACabinet
    })
}

pub fn length_declared_with_room_for_the_header(
    cabinet: &Object<'_>,
) -> Result<Option<u64>, InputError> {
    Ok(Tables::of(cabinet)?
        .filter(Tables::declares_room_for_its_header)
        .map(|tables| u64::from(tables.declared_length)))
}

fn every_record_is_whole(tables: &mut Tables<'_, '_>) -> Result<bool, InputError> {
    loop {
        match tables.next_folder()? {
            Record::Read(_) => {}
            Record::Unreadable => return Ok(false),
            Record::NoneLeft => break,
        }
    }
    loop {
        match tables.next_file()? {
            Record::Read(FileRecord { file: Some(_), .. }) => {}
            Record::Read(FileRecord { file: None, .. }) | Record::Unreadable => return Ok(false),
            Record::NoneLeft => return Ok(true),
        }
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
