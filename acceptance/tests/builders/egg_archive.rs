use std::io::Write as _;

use flate2::{Compression, Crc, write::DeflateEncoder};

const ARCHIVE: u32 = 0x4147_4745;
const FILE: u32 = 0x0a85_90e3;
const BLOCK: u32 = 0x02b5_0c13;
const END: u32 = 0x08e2_8222;
const FILE_NAME: u32 = 0x0a85_91ac;
const ENCRYPTION: u32 = 0x08d1_470f;
const WINDOWS_INFORMATION: u32 = 0x2c86_950b;
const UNIX_INFORMATION: u32 = 0x1ee9_22e5;
const WINDOWS_DIRECTORY: u8 = 0x40;
const UNIX_DIRECTORY: u32 = 0x4_0000;
const COMMENT: u32 = 0x04c6_3672;
const SPLIT: u32 = 0x24f5_a262;
const SOLID: u32 = 0x24e5_a060;
const DUMMY: u32 = 0x0746_3307;
const UNKNOWN_RECORD: u32 = 0x1234_5678;
const VERSION: u16 = 0x0100;
const NAMES_A_CODE_PAGE: u8 = 0x08;
const NAMES_A_PARENT: u8 = 0x10;
const SIZE_IN_FOUR_BYTES: u8 = 0x01;
const ENCRYPTED: u8 = 0x04;
const KOREAN: u16 = 949;
const ZIP_CRYPTO: u8 = 0;
const ZIP_CRYPTO_BYTES: usize = 16;
pub const END_MARK: [u8; 4] = END.to_le_bytes();

const FIELD_SIZE_AT: usize = 5;
const FIELD_HEAD_BYTES: usize = 7;
pub const FIELDS_OF_A_FILE: [u32; 5] = [
    FILE_NAME,
    WINDOWS_INFORMATION,
    UNIX_INFORMATION,
    COMMENT,
    DUMMY,
];
pub const FIELDS_OF_AN_ARCHIVE: [u32; 4] = [SPLIT, DUMMY, SOLID, UNKNOWN_RECORD];

pub const STORED: u8 = 0;
pub const DEFLATE: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionSize {
    OfTheWholeField,
    OfItsDataAlone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSize {
    OfTheNameAlone,
    OfTheNameAndWhatStandsBeforeIt,
}

#[derive(Debug, Clone)]
pub struct Block {
    method: u8,
    size: u32,
    crc: u32,
    packed: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    size: u64,
    fields: Vec<u8>,
    blocks: Vec<Block>,
}

#[must_use]
pub fn deflated(contents: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

impl Block {
    #[must_use]
    pub fn stored(contents: &[u8]) -> Self {
        Self::packed_as(STORED, contents, contents.to_vec())
    }

    #[must_use]
    pub fn deflated(contents: &[u8]) -> Self {
        Self::packed_as(DEFLATE, contents, deflated(contents))
    }

    #[must_use]
    pub fn packed_as(method: u8, contents: &[u8], packed: Vec<u8>) -> Self {
        let mut crc = Crc::new();
        crc.update(contents);
        Self {
            method,
            size: u32::try_from(contents.len()).unwrap(),
            crc: crc.sum(),
            packed,
        }
    }

    #[must_use]
    pub const fn declaring(mut self, size: u32) -> Self {
        self.size = size;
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
        let mut header = BLOCK.to_le_bytes().to_vec();
        header.extend_from_slice(&[self.method, 0]);
        header.extend_from_slice(&self.size.to_le_bytes());
        header.extend_from_slice(&u32::try_from(self.packed.len()).unwrap().to_le_bytes());
        header.extend_from_slice(&self.crc.to_le_bytes());
        header.extend_from_slice(&END_MARK);
        header
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        [self.header(), self.packed.clone()].concat()
    }
}

impl Entry {
    #[must_use]
    pub fn of(name: &str, blocks: Vec<Block>) -> Self {
        Self {
            size: blocks.iter().map(|block| u64::from(block.size)).sum(),
            fields: field(FILE_NAME, name.as_bytes()),
            blocks,
        }
    }

    #[must_use]
    pub fn stored(name: &str, contents: &[u8]) -> Self {
        Self::of(name, vec![Block::stored(contents)])
    }

    #[must_use]
    pub fn deflated(name: &str, contents: &[u8]) -> Self {
        Self::of(name, vec![Block::deflated(contents)])
    }

    #[must_use]
    pub fn named_at_length(mut self, name: &[u8]) -> Self {
        let size = u32::try_from(name.len()).unwrap();
        self.fields = [
            FILE_NAME.to_le_bytes().as_slice(),
            &[SIZE_IN_FOUR_BYTES],
            &size.to_le_bytes(),
            name,
        ]
        .concat();
        self
    }

    #[must_use]
    pub fn encrypted_by(mut self, method: u8, following: usize) -> Self {
        let mut data = vec![method];
        data.resize(1 + following, 0x5a);
        self.fields.extend_from_slice(&field(ENCRYPTION, &data));
        self
    }

    #[must_use]
    pub fn named_in_a_code_page(mut self, name: &str, size: NameSize) -> Self {
        let mut named = field(
            FILE_NAME,
            &[KOREAN.to_le_bytes().as_slice(), name.as_bytes()].concat(),
        );
        named[4] = NAMES_A_CODE_PAGE;
        if size == NameSize::OfTheNameAlone {
            let of_the_name = u16::try_from(name.len()).unwrap();
            named[5..7].copy_from_slice(&of_the_name.to_le_bytes());
        }
        self.fields = named;
        self
    }

    #[must_use]
    pub fn named_under_a_parent(mut self, name: &str, size: NameSize) -> Self {
        let mut named = field(FILE_NAME, &[[0; 4].as_slice(), name.as_bytes()].concat());
        named[4] = NAMES_A_PARENT;
        if size == NameSize::OfTheNameAlone {
            let of_the_name = u16::try_from(name.len()).unwrap();
            named[5..7].copy_from_slice(&of_the_name.to_le_bytes());
        }
        self.fields = named;
        self
    }

    #[must_use]
    pub fn holding_the_field_of_a_solid_archive(mut self) -> Self {
        self.fields.extend_from_slice(&field(SOLID, b""));
        self
    }

    #[must_use]
    pub fn holding_a_record_of_no_known_kind(mut self) -> Self {
        self.fields
            .extend_from_slice(&field(UNKNOWN_RECORD, b"unknown"));
        self
    }

    #[must_use]
    pub fn encrypted(mut self, size: EncryptionSize) -> Self {
        let mut data = vec![ZIP_CRYPTO];
        data.resize(1 + ZIP_CRYPTO_BYTES, 0x5a);
        let mut encryption = field(ENCRYPTION, &data);
        if size == EncryptionSize::OfTheWholeField {
            let whole = u16::try_from(encryption.len()).unwrap();
            encryption[5..7].copy_from_slice(&whole.to_le_bytes());
        }
        self.fields.extend_from_slice(&encryption);
        self
    }

    #[must_use]
    pub fn packed_on_windows(mut self, is_directory: bool) -> Self {
        let attributes = if is_directory { WINDOWS_DIRECTORY } else { 0 };
        let information = [[7; 8].as_slice(), &[attributes]].concat();
        self.fields
            .extend_from_slice(&field(WINDOWS_INFORMATION, &information));
        self
    }

    #[must_use]
    pub fn packed_on_unix(mut self, is_directory: bool) -> Self {
        let mode = if is_directory { UNIX_DIRECTORY } else { 0 };
        let information = [mode.to_le_bytes().as_slice(), &[7; 16]].concat();
        self.fields
            .extend_from_slice(&field(UNIX_INFORMATION, &information));
        self
    }

    #[must_use]
    pub fn holding_a_dummy_record(mut self) -> Self {
        self.fields.extend_from_slice(&dummy_record());
        self
    }

    #[must_use]
    pub fn commented(mut self, comment: &[u8]) -> Self {
        self.fields.extend_from_slice(&field(COMMENT, comment));
        self
    }

    #[must_use]
    pub const fn declaring(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    #[must_use]
    pub fn header(&self) -> Vec<u8> {
        let mut header = FILE.to_le_bytes().to_vec();
        header.extend_from_slice(&[0; 4]);
        header.extend_from_slice(&self.size.to_le_bytes());
        header.extend_from_slice(&self.fields);
        header.extend_from_slice(&END_MARK);
        header
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        [self.header(), self.blocks_bytes()].concat()
    }

    #[must_use]
    pub fn blocks_bytes(&self) -> Vec<u8> {
        self.blocks.iter().flat_map(Block::bytes).collect()
    }
}

fn field(magic: u32, data: &[u8]) -> Vec<u8> {
    let mut field = magic.to_le_bytes().to_vec();
    field.push(0);
    field.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
    field.extend_from_slice(data);
    field
}

#[must_use]
pub fn comment(text: &[u8]) -> Vec<u8> {
    field(COMMENT, text)
}

#[must_use]
pub fn encrypted_comment(text: &[u8]) -> Vec<u8> {
    let mut comment = field(COMMENT, text);
    comment[4] = ENCRYPTED;
    comment
}

#[must_use]
pub fn dummy_record() -> Vec<u8> {
    field(DUMMY, b"a record of no use")
}

fn head_with(fields: &[u8]) -> Vec<u8> {
    let mut head = ARCHIVE.to_le_bytes().to_vec();
    head.extend_from_slice(&VERSION.to_le_bytes());
    head.extend_from_slice(&[0x11; 4]);
    head.extend_from_slice(&[0; 4]);
    head.extend_from_slice(fields);
    head.extend_from_slice(&END_MARK);
    head
}

#[must_use]
pub fn head() -> Vec<u8> {
    head_with(&[])
}

#[must_use]
pub fn head_holding_every_field() -> Vec<u8> {
    let fields = [
        field(SPLIT, &[0; 8]),
        dummy_record(),
        field(SOLID, &[]),
        field(UNKNOWN_RECORD, b""),
    ];
    head_with(&fields.concat())
}

#[must_use]
pub fn head_of_a_solid_archive(data: &[u8]) -> Vec<u8> {
    head_with(&field(SOLID, data))
}

#[must_use]
pub fn with_the_first_field_ending_at(archive: &[u8], magic: u32, end: usize) -> Vec<u8> {
    let magic = magic.to_le_bytes();
    let at = archive
        .windows(magic.len())
        .position(|bytes| bytes == magic)
        .unwrap();
    let size = u16::try_from(end - at - FIELD_HEAD_BYTES).unwrap();
    let mut changed = archive.to_vec();
    changed[at + FIELD_SIZE_AT..at + FIELD_HEAD_BYTES].copy_from_slice(&size.to_le_bytes());
    changed
}

#[must_use]
pub fn egg_archive(entries: &[Entry]) -> Vec<u8> {
    let mut archive = head();
    for entry in entries {
        archive.extend_from_slice(&entry.bytes());
    }
    archive.extend_from_slice(&END_MARK);
    archive
}

#[must_use]
pub fn egg_archive_commented_in_its_head(text: &[u8], entries: &[Entry]) -> Vec<u8> {
    let files: Vec<u8> = entries.iter().flat_map(Entry::bytes).collect();
    [head_with(&comment(text)), files, END_MARK.to_vec()].concat()
}

#[must_use]
pub fn volume_of_an_egg(before: u32, after: u32, entries: &[Entry]) -> Vec<u8> {
    let ids = [before.to_le_bytes(), after.to_le_bytes()].concat();
    let mut archive = head_with(&field(SPLIT, &ids));
    for entry in entries {
        archive.extend_from_slice(&entry.bytes());
    }
    archive.extend_from_slice(&END_MARK);
    archive
}

#[must_use]
pub fn solid_egg_archive(files: &[(&str, &[u8])], blocks: &[Block]) -> Vec<u8> {
    let files: Vec<Entry> = files
        .iter()
        .map(|(name, contents)| {
            let size = u64::try_from(contents.len()).unwrap();
            Entry::of(name, Vec::new()).declaring(size)
        })
        .collect();
    solid_egg_archive_of(&[], &files, blocks)
}

#[must_use]
pub fn solid_egg_archive_of(comments: &[Vec<u8>], files: &[Entry], blocks: &[Block]) -> Vec<u8> {
    let comments: Vec<u8> = comments.iter().flat_map(|text| comment(text)).collect();
    let mut archive = head_of_a_solid_archive(&[]);
    for file in files {
        archive.extend_from_slice(&file.header());
    }
    for block in blocks {
        archive.extend_from_slice(&block.bytes());
    }
    archive.extend_from_slice(&comments);
    archive.extend_from_slice(&END_MARK);
    archive
}
