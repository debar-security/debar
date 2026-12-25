use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::hfs_plus::volume::Fork;
use crate::object::Object;

pub const FOLDER: u16 = 1;
pub const FILE: u16 = 2;
pub const THREADS: [u16; 2] = [3, 4];
pub const FILE_RECORD_BYTES: usize = 248;
const NUMBER_AT: usize = 8;
const OWNER_FLAGS_AT: usize = 41;
const COMPRESSED: u8 = 0x20;
const MODE_AT: usize = 42;
const TYPE_IN_THE_MODE: u16 = 0o170_000;
const REGULAR_FILE: u16 = 0o100_000;
const DATA_FORK_AT: usize = 88;
const RESOURCE_FORK_AT: usize = 168;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRecord {
    pub number: u32,
    pub is_a_regular_file: bool,
    pub is_said_to_be_compressed: bool,
    pub data: Fork,
    pub resource: Fork,
}

impl FileRecord {
    pub fn at(node: &[u8], body: usize) -> Self {
        let flags = node
            .get(body.saturating_add(OWNER_FLAGS_AT))
            .copied()
            .unwrap_or(0);
        Self {
            number: big_endian_u32(node, body.saturating_add(NUMBER_AT)),
            is_a_regular_file: big_endian_u16(node, body.saturating_add(MODE_AT))
                & TYPE_IN_THE_MODE
                == REGULAR_FILE,
            is_said_to_be_compressed: flags & COMPRESSED != 0,
            data: Fork::at(node, body.saturating_add(DATA_FORK_AT)),
            resource: Fork::at(node, body.saturating_add(RESOURCE_FORK_AT)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieceOfAFile {
    Decompressed,
    DataFork,
    ResourceFork,
}

pub const PIECES_OF_A_FILE: [PieceOfAFile; 3] = [
    PieceOfAFile::Decompressed,
    PieceOfAFile::DataFork,
    PieceOfAFile::ResourceFork,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlaceInTheCatalog(u64);

impl PlaceInTheCatalog {
    pub fn of(node: u32, record: usize, piece: PieceOfAFile) -> Self {
        let record = u64::try_from(record).unwrap_or(u64::MAX) & 0xffff;
        let piece = match piece {
            PieceOfAFile::Decompressed => 0,
            PieceOfAFile::DataFork => 1,
            PieceOfAFile::ResourceFork => 2,
        };
        Self((u64::from(node) << 18) | (record << 2) | piece)
    }
}

pub type DigestOfWhatWasRead = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandedOn {
    pub place: PlaceInTheCatalog,
    pub reads: DigestOfWhatWasRead,
}

pub fn digest_of_an_attribute(
    value: &[u8],
    object: &Object<'_>,
) -> Result<DigestOfWhatWasRead, InputError> {
    object.charge_decoded(value.len())?;
    Ok(Sha256::digest(value).into())
}
