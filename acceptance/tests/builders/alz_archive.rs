use std::io::Write as _;

use flate2::{Compression, Crc, write::DeflateEncoder};

const ARCHIVE: [u8; 4] = *b"ALZ\x01";
const MEMBER: [u8; 4] = *b"BLZ\x01";
const CENTRAL_PART: [u8; 4] = *b"CLZ\x01";
const END: [u8; 4] = *b"CLZ\x02";
const END_OF_A_VOLUME: [u8; 4] = *b"CLZ\x03";
const CENTRAL_FIELDS: usize = 8;
const VERSION: u16 = 10;
const ORDINARY: u8 = 0x20;
const DIRECTORY: u8 = 0x10;
const ENCRYPTED: u8 = 0x01;
const ENCRYPTION_HEADER: [u8; 12] = [0x5a; 12];
const BZIP2_BLOCK: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
const BZIP2_END: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
const BZIP2_BLOCK_AT: usize = 32;
const BITS_OF_CHECK_AND_RANDOMISING: usize = 33;
const ALZ_BLOCK: [u8; 4] = *b"DLZ\x01";
const ALZ_END_OF_BLOCKS: [u8; 4] = *b"DLZ\x02";

pub const STORED: u8 = 0;
pub const BZIP2: u8 = 1;
pub const DEFLATE: u8 = 2;

#[derive(Debug, Clone)]
pub struct Entry {
    name: Vec<u8>,
    attributes: u8,
    is_encrypted: bool,
    width: usize,
    method: u8,
    size: u64,
    crc: u32,
    packed: Vec<u8>,
}

impl Entry {
    #[must_use]
    pub fn stored(name: &str, contents: &[u8]) -> Self {
        Self::packed_as(name, STORED, contents, contents.to_vec())
    }

    #[must_use]
    pub fn deflated(name: &str, contents: &[u8]) -> Self {
        Self::packed_as(name, DEFLATE, contents, deflated(contents))
    }

    #[must_use]
    pub fn packed_as(name: &str, method: u8, contents: &[u8], packed: Vec<u8>) -> Self {
        let mut crc = Crc::new();
        crc.update(contents);
        Self {
            name: name.as_bytes().to_vec(),
            attributes: ORDINARY,
            is_encrypted: false,
            width: 4,
            method,
            size: u64::try_from(contents.len()).unwrap(),
            crc: crc.sum(),
            packed,
        }
    }

    #[must_use]
    pub fn directory(name: &str) -> Self {
        Self {
            attributes: DIRECTORY,
            width: 0,
            ..Self::stored(name, b"")
        }
    }

    #[must_use]
    pub fn with_a_name_that_takes_in(mut self, bytes: &[u8]) -> Self {
        self.name.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub const fn encrypted(mut self) -> Self {
        self.is_encrypted = true;
        self
    }

    #[must_use]
    pub const fn with_sizes_of(mut self, width: usize) -> Self {
        self.width = width;
        self
    }

    #[must_use]
    pub const fn declaring(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    #[must_use]
    pub fn with_bytes_behind_its_stream(mut self, bytes: &[u8]) -> Self {
        self.packed.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub const fn with_the_check_of_other_bytes(mut self) -> Self {
        self.crc ^= 1;
        self
    }

    #[must_use]
    pub const fn packed_size(&self) -> usize {
        self.packed.len()
    }

    #[must_use]
    pub fn header(&self) -> Vec<u8> {
        let mut header = MEMBER.to_vec();
        header.extend_from_slice(&u16::try_from(self.name.len()).unwrap().to_le_bytes());
        header.push(self.attributes);
        header.extend_from_slice(&[0; 4]);
        let encrypted = if self.is_encrypted { ENCRYPTED } else { 0 };
        header.push(u8::try_from(self.width).unwrap() << 4 | encrypted);
        header.push(0);
        if self.width > 0 {
            header.extend_from_slice(&[self.method, 0]);
            header.extend_from_slice(&self.crc.to_le_bytes());
            let packed = u64::try_from(self.packed.len()).unwrap();
            for size in [packed, self.size] {
                header.extend_from_slice(&size.to_le_bytes()[..self.width]);
            }
        }
        header.extend_from_slice(&self.name);
        if self.is_encrypted {
            header.extend_from_slice(&ENCRYPTION_HEADER);
        }
        header
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        [self.header(), self.packed.clone()].concat()
    }
}

#[must_use]
pub fn deflated(contents: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

#[must_use]
pub fn blocks_as_alz_holds_them(one_block_bzip2_file: &[u8]) -> Vec<u8> {
    let bits = bits_of(one_block_bzip2_file);
    let end_magic = bits_of(&BZIP2_END);
    let end = bits
        .windows(end_magic.len())
        .rposition(|window| window == end_magic)
        .unwrap();
    let block = BZIP2_BLOCK_AT + BZIP2_BLOCK.len() * 8;
    let mut held = bits_of(&ALZ_BLOCK);
    held.extend_from_slice(&bits[block + BITS_OF_CHECK_AND_RANDOMISING..end]);
    held.extend(bits_of(&ALZ_END_OF_BLOCKS));
    held.chunks(8)
        .map(|byte| {
            let value = byte
                .iter()
                .fold(0u8, |held, bit| held << 1 | u8::from(*bit));
            value << (8 - byte.len())
        })
        .collect()
}

fn bits_of(bytes: &[u8]) -> Vec<bool> {
    bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| byte >> shift & 1 == 1))
        .collect()
}

#[must_use]
pub fn head() -> Vec<u8> {
    head_of_volume(0)
}

fn head_of_volume(number: u16) -> Vec<u8> {
    let mut head = ARCHIVE.to_vec();
    head.extend_from_slice(&VERSION.to_le_bytes());
    head.extend_from_slice(&number.to_le_bytes());
    head
}

#[must_use]
pub fn ending() -> Vec<u8> {
    ending_with(END)
}

fn ending_with(mark: [u8; 4]) -> Vec<u8> {
    [CENTRAL_PART.as_slice(), &[0; CENTRAL_FIELDS], &mark].concat()
}

#[must_use]
pub fn alz_archive(entries: &[Entry]) -> Vec<u8> {
    let members = entries.iter().flat_map(Entry::bytes).collect();
    [head(), members, ending()].concat()
}

#[must_use]
pub fn volume_of_an_alz(number: u16, is_last: bool, entries: &[Entry]) -> Vec<u8> {
    let members = entries.iter().flat_map(Entry::bytes).collect();
    let mark = if is_last { END } else { END_OF_A_VOLUME };
    [head_of_volume(number), members, ending_with(mark)].concat()
}
