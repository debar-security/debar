#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::io::Write as _;

use flate2::Compression;
use flate2::write::DeflateEncoder;

fn length_of(contents: &[u8]) -> u64 {
    u64::try_from(contents.len()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edition {
    FilesPointedAt,
    FilesInRecords,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packed {
    InChunks,
    AsOneStream,
    NotAtAll,
}

const CHUNK_BYTES: usize = 10_240;
const TABLES_AT: usize = 512;
const TABLES_BYTES: usize = 0x30;
const DATA_AT: usize = 512;
const SPLIT: u16 = 1;
const SCRAMBLED: u16 = 2;
const COMPRESSED: u16 = 4;
pub const INVALID: u16 = 8;
const LINKED_TO_THE_PREVIOUS: u8 = 1;
const VERSION_AT: usize = 4;
const DATA_START_AT: usize = 20;
const RECORDS_AT: usize = TABLES_AT + TABLES_BYTES;
const NO_PLACE: u64 = 0x7fff_ffff;
const POINTED_AT_BYTES: usize = 0x3a;
const RECORD_BYTES: usize = 0x57;

#[derive(Debug, Clone)]
pub struct CabinetFile {
    pub name: String,
    pub data: Vec<u8>,
    pub expanded: u64,
    pub flags: u16,
    pub linked_to: Option<u32>,
}

impl CabinetFile {
    #[must_use]
    pub fn holding(name: &str, contents: &[u8], packed: Packed) -> Self {
        let (data, flags) = match packed {
            Packed::InChunks => (
                contents
                    .chunks(CHUNK_BYTES)
                    .flat_map(|chunk| in_a_chunk(&raw_stream(chunk)))
                    .collect(),
                COMPRESSED,
            ),
            Packed::AsOneStream => (raw_stream_without_an_end(contents), COMPRESSED),
            Packed::NotAtAll => (contents.to_vec(), 0),
        };
        Self {
            name: name.to_owned(),
            data,
            expanded: length_of(contents),
            flags,
            linked_to: None,
        }
    }

    #[must_use]
    pub fn of_the_chunks(name: &str, chunks: &[Vec<u8>], expanded: u64) -> Self {
        Self {
            name: name.to_owned(),
            data: chunks.iter().flat_map(|chunk| in_a_chunk(chunk)).collect(),
            expanded,
            flags: COMPRESSED,
            linked_to: None,
        }
    }

    #[must_use]
    pub fn scrambled(mut self) -> Self {
        for (byte, turn) in self.data.iter_mut().zip((0..0x47u8).cycle()) {
            *byte = byte.wrapping_add(turn).rotate_left(2) ^ 0xd5;
        }
        self.flags |= SCRAMBLED;
        self
    }

    #[must_use]
    pub fn linked_to(mut self, index: u32) -> Self {
        self.linked_to = Some(index);
        self
    }

    #[must_use]
    pub fn flagged(mut self, flags: u16) -> Self {
        self.flags |= flags;
        self
    }
}

#[must_use]
pub fn in_a_chunk(stream: &[u8]) -> Vec<u8> {
    let length = u16::try_from(stream.len()).unwrap_or(u16::MAX);
    [length.to_le_bytes().as_slice(), stream].concat()
}

#[must_use]
pub fn raw_stream(contents: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    match encoder.write_all(contents) {
        Ok(()) => encoder.finish().unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

fn raw_stream_without_an_end(contents: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    match encoder.write_all(contents).and_then(|()| encoder.flush()) {
        Ok(()) => encoder.get_ref().clone(),
        Err(_) => Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub struct CabinetSet {
    pub header: Vec<u8>,
    pub volumes: Vec<Vec<u8>>,
}

impl CabinetSet {
    #[must_use]
    pub fn of(edition: Edition, files: &[CabinetFile], bytes_a_volume: usize) -> Self {
        Self::with_data_at(DATA_AT, edition, files, bytes_a_volume)
    }

    #[must_use]
    pub fn with_data_at(
        data_at: usize,
        edition: Edition,
        files: &[CabinetFile],
        bytes_a_volume: usize,
    ) -> Self {
        let data: Vec<u8> = files.iter().flat_map(|file| file.data.clone()).collect();
        let mut starts = Vec::new();
        let mut at = 0;
        for file in files {
            starts.push(at);
            at += file.data.len();
        }
        let header = tables(data_at, edition, files, &starts, bytes_a_volume);
        let volumes = data
            .chunks(bytes_a_volume)
            .enumerate()
            .map(|(place, piece)| {
                volume(
                    data_at,
                    edition,
                    files,
                    &starts,
                    place * bytes_a_volume,
                    piece,
                )
            })
            .collect();
        Self { header, volumes }
    }

    #[must_use]
    pub fn in_one_cabinet(edition: Edition, files: &[CabinetFile]) -> Vec<u8> {
        let length: usize = files.iter().map(|file| file.data.len()).sum();
        let holding_no_tables = Self::of(edition, files, length.max(1));
        let data_at = holding_no_tables.header.len();
        let set = Self::with_data_at(data_at, edition, files, length.max(1));
        let mut cabinet = set.volumes.concat();
        cabinet[12..20].copy_from_slice(&set.header[12..20]);
        cabinet[TABLES_AT..data_at].copy_from_slice(&set.header[TABLES_AT..]);
        cabinet
    }

    #[must_use]
    pub fn named(&self) -> Vec<(String, &[u8])> {
        let volumes = (1..)
            .zip(&self.volumes)
            .map(|(number, volume)| (format!("data{number}.cab"), volume.as_slice()));
        std::iter::once(("data1.hdr".to_owned(), self.header.as_slice()))
            .chain(volumes)
            .collect()
    }
}

fn common_header(edition: Edition, tables_at: usize, tables_length: usize) -> Vec<u8> {
    let version: u32 = match edition {
        Edition::FilesPointedAt => 0x0100_0004,
        Edition::FilesInRecords => 0x0100_6000,
    };
    let mut bytes = b"ISc(".to_vec();
    for number in [version, 0] {
        bytes.extend(number.to_le_bytes());
    }
    for number in [tables_at, tables_length] {
        bytes.extend(u32::try_from(number).unwrap_or(u32::MAX).to_le_bytes());
    }
    bytes
}

fn volume(
    data_at: usize,
    edition: Edition,
    files: &[CabinetFile],
    starts: &[usize],
    from: usize,
    piece: &[u8],
) -> Vec<u8> {
    let to = from + piece.len();
    let lies_here = |place: &usize| {
        let start = starts[*place];
        start < to && start + files[*place].data.len() > from
    };
    let first = (0..files.len()).find(lies_here).unwrap_or(0);
    let last = (0..files.len()).rfind(lies_here).unwrap_or(0);
    let end = |place: usize| starts[place] + files[place].data.len();
    let piece_of = |place: usize, is_cut: bool| {
        if !is_cut {
            return [0; 3];
        }
        let start = starts[place].max(from);
        let length = end(place).min(to) - start;
        [
            u64::try_from(data_at + start - from).unwrap_or(0),
            if files[place].flags & COMPRESSED == 0 {
                u64::try_from(length).unwrap_or(0)
            } else {
                files[place].expanded
            },
            u64::try_from(length).unwrap_or(0),
        ]
    };
    let mut last_piece = piece_of(last, end(last) > to);
    if last_piece[0] == 0 && edition == Edition::FilesInRecords {
        last_piece[0] = NO_PLACE;
    }
    let numbers: Vec<u64> = piece_of(first, starts[first] < from)
        .into_iter()
        .chain(last_piece)
        .collect();
    let mut bytes = common_header(edition, 0, 0);
    let mut push = |number: u64, is_wide: bool| {
        let number = number.to_le_bytes();
        let is_long = is_wide && edition == Edition::FilesInRecords;
        bytes.extend_from_slice(&number[..if is_long { 8 } else { 4 }]);
    };
    push(u64::try_from(data_at).unwrap_or(0), true);
    if edition == Edition::FilesPointedAt {
        push(0, false);
    }
    for index in [first, last] {
        push(u64::try_from(index).unwrap_or(0), false);
    }
    for number in numbers {
        push(number, true);
    }
    bytes.resize(data_at, 0);
    bytes.extend_from_slice(piece);
    bytes
}

fn tables(
    data_at: usize,
    edition: Edition,
    files: &[CabinetFile],
    starts: &[usize],
    bytes_a_volume: usize,
) -> Vec<u8> {
    let pointers = match edition {
        Edition::FilesPointedAt => files.len() * 4,
        Edition::FilesInRecords => 0,
    };
    let record_bytes = match edition {
        Edition::FilesPointedAt => POINTED_AT_BYTES,
        Edition::FilesInRecords => RECORD_BYTES,
    };
    let mut names = Vec::new();
    let names_at = pointers + files.len() * record_bytes;
    let mut table: Vec<u8> = Vec::new();
    if edition == Edition::FilesPointedAt {
        for place in 0..files.len() {
            let at = u32::try_from(pointers + place * record_bytes).unwrap_or(0);
            table.extend(at.to_le_bytes());
        }
    }
    for (file, start) in files.iter().zip(starts) {
        let text_at = u32::try_from(names_at + names.len()).unwrap_or(0);
        names.extend_from_slice(file.name.as_bytes());
        names.push(0);
        let is_cut = start % bytes_a_volume + file.data.len() > bytes_a_volume;
        let flags = file.flags | if is_cut { SPLIT } else { 0 };
        let volume = u16::try_from(start / bytes_a_volume + 1).unwrap_or(u16::MAX);
        let place = u64::try_from(data_at + start % bytes_a_volume).unwrap_or(u64::MAX);
        let sizes = [file.expanded, length_of(&file.data)];
        let from = table.len();
        match edition {
            Edition::FilesPointedAt => {
                let short = |number: u64| u32::try_from(number).unwrap_or(u32::MAX).to_le_bytes();
                table.extend(text_at.to_le_bytes());
                table.extend([0; 4]);
                table.extend(flags.to_le_bytes());
                for size in sizes {
                    table.extend(short(size));
                }
                table.resize(from + 0x26, 0);
                table.extend(short(place));
            }
            Edition::FilesInRecords => {
                table.extend(flags.to_le_bytes());
                for number in [sizes[0], sizes[1], place] {
                    table.extend(number.to_le_bytes());
                }
                table.resize(from + 58, 0);
                table.extend(text_at.to_le_bytes());
                if let Some(index) = file.linked_to {
                    table.resize(from + 76, 0);
                    table.extend(index.to_le_bytes());
                    table.resize(from + 84, 0);
                    table.push(LINKED_TO_THE_PREVIOUS);
                }
                table.resize(from + 85, 0);
                table.extend(volume.to_le_bytes());
            }
        }
        table.resize(from + record_bytes, 0);
    }
    table.extend(names);
    let mut bytes = common_header(edition, TABLES_AT, TABLES_BYTES);
    bytes.resize(TABLES_AT + TABLES_BYTES, 0);
    let mut put = |at: usize, number: usize| {
        let number = u32::try_from(number).unwrap_or(u32::MAX).to_le_bytes();
        bytes[TABLES_AT + at..TABLES_AT + at + 4].copy_from_slice(&number);
    };
    put(0x0c, TABLES_BYTES);
    put(0x14, table.len());
    put(0x18, table.len());
    put(0x28, files.len());
    bytes.extend(table);
    bytes
}

#[must_use]
pub fn of_the_version(mut cabinet: Vec<u8>, version: u32) -> Vec<u8> {
    cabinet[VERSION_AT..VERSION_AT + 4].copy_from_slice(&version.to_le_bytes());
    cabinet
}

#[must_use]
pub fn with_data_starting_at(mut cabinet: Vec<u8>, data_at: usize) -> Vec<u8> {
    let data_at = u32::try_from(data_at).unwrap_or(u32::MAX);
    cabinet[DATA_START_AT..DATA_START_AT + 4].copy_from_slice(&data_at.to_le_bytes());
    cabinet
}

pub fn place_in_the_cabinet(
    tables: &mut [u8],
    edition: Edition,
    files: usize,
    file: usize,
    at: usize,
) {
    let place_in_a_record = match edition {
        Edition::FilesPointedAt => 0x26,
        Edition::FilesInRecords => 18,
    };
    number_of_a_file(tables, edition, files, file, place_in_a_record, at);
}

pub fn compressed_to(
    tables: &mut [u8],
    edition: Edition,
    files: usize,
    file: usize,
    length: usize,
) {
    let place_in_a_record = match edition {
        Edition::FilesPointedAt => 14,
        Edition::FilesInRecords => 10,
    };
    number_of_a_file(tables, edition, files, file, place_in_a_record, length);
}

fn number_of_a_file(
    tables: &mut [u8],
    edition: Edition,
    files: usize,
    file: usize,
    place_in_a_record: usize,
    number: usize,
) {
    let (first, bytes_a_record) = match edition {
        Edition::FilesPointedAt => (RECORDS_AT + files * 4, POINTED_AT_BYTES),
        Edition::FilesInRecords => (RECORDS_AT, RECORD_BYTES),
    };
    let from = first + file * bytes_a_record + place_in_a_record;
    let number = u32::try_from(number).unwrap_or(u32::MAX);
    tables[from..from + 4].copy_from_slice(&number.to_le_bytes());
}

pub fn not_marked_as_split(tables: &mut [u8], files: usize) {
    for file in 0..files {
        let flags = RECORDS_AT + files * 4 + file * POINTED_AT_BYTES + 8;
        tables[flags] &= !SPLIT.to_le_bytes()[0];
    }
}
