use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;

pub const HANGUL_HEADER_STREAM: &str = "fileheader";
pub const HANGUL_HEADER_BYTES_READ: u64 = 40;
pub const DOCUMENT_INFORMATION_STREAM: &str = "docinfo";
const SIGNATURE: &[u8] = b"HWP Document File";
const FLAGS_AT: usize = 36;
const COMPRESSED: u32 = 0x1;
const PASSWORD: u32 = 0x2;
const RIGHTS_MANAGED: u32 = 0x10;
const CERTIFICATE_ENCRYPTED: u32 = 0x100;
const CERTIFICATE_RIGHTS_MANAGED: u32 = 0x400;
const ENCRYPTED: u32 =
    PASSWORD | RIGHTS_MANAGED | CERTIFICATE_ENCRYPTED | CERTIFICATE_RIGHTS_MANAGED;
const STREAMS_THE_REFERENCE_INFLATES: [&str; 6] = [
    "bin",
    "jscriptversion",
    "defaultjscript",
    "section",
    "viewtext",
    "docinfo",
];
const OTHER_COMPRESSED_STREAMS: [&str; 2] = ["versionlog", "historylastdoc"];
const ENTRIES_OF_A_DOCUMENT: [&str; 5] = [
    HANGUL_HEADER_STREAM,
    DOCUMENT_INFORMATION_STREAM,
    "bodytext",
    "viewtext",
    "_5_hwpsummaryinformation",
];
const ENTRIES_THAT_SHOW_A_DOCUMENT: u32 = 2;
const BINARY_ITEM: &str = "bin";
const DIGITS_OF_AN_ITEM: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HangulHeader {
    flags: u32,
}

impl HangulHeader {
    pub fn read_from(beginning: &[u8]) -> Option<Self> {
        beginning.starts_with(SIGNATURE).then(|| Self {
            flags: Fields::of(beginning).u32_at(FLAGS_AT),
        })
    }

    pub fn the_reference_inflates(self, name: Option<&str>) -> bool {
        self.flags & PASSWORD == 0
            && self.says_compressed()
            && name.is_some_and(|name| starts_with_one_of(name, &STREAMS_THE_REFERENCE_INFLATES))
    }

    pub const fn says_compressed(self) -> bool {
        self.flags & COMPRESSED != 0
    }

    pub const fn says_encrypted(self) -> bool {
        self.flags & ENCRYPTED != 0
    }
}

pub fn is_named_as_compressed(name: &str) -> bool {
    starts_with_one_of(name, &STREAMS_THE_REFERENCE_INFLATES)
        || starts_with_one_of(name, &OTHER_COMPRESSED_STREAMS)
}

pub fn number_of_a_binary_item(name: &str) -> Option<u16> {
    let digits = name
        .strip_prefix(BINARY_ITEM)?
        .get(..DIGITS_OF_AN_ITEM)
        .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_hexdigit()))?;
    u16::from_str_radix(digits, 16).ok()
}

const BEGINNING_BYTES: usize = 12;
const BITMAP_MARK: &[u8] = b"BM";
const BITMAP_LENGTH_AT: usize = 2;
const BEHIND_ITS_SIZE: usize = 4;
const BEGINNINGS_OF_FILES: [&[u8]; 4] = [
    b"\xff\xd8\xff",
    b"\x89PNG\r\n\x1a\n",
    b"GIF8",
    COMPOUND_FILE,
];
const COMPOUND_FILE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

pub struct StreamsBeginning {
    pub bytes: [u8; BEGINNING_BYTES],
    pub length: u64,
}

impl StreamsBeginning {
    pub fn of(stream: &dyn ObjectBytes) -> Result<Self, InputError> {
        let length = stream.length();
        let mut bytes = [0u8; BEGINNING_BYTES];
        let there = usize::try_from(length).unwrap_or(usize::MAX);
        if let Some(read) = bytes.get_mut(..there.min(BEGINNING_BYTES)) {
            stream.read_at(0, read)?;
        }
        Ok(Self { bytes, length })
    }

    pub fn is_that_of_a_file(&self) -> bool {
        let fields = Fields::of(&self.bytes);
        BEGINNINGS_OF_FILES
            .iter()
            .any(|beginning| self.bytes.starts_with(beginning))
            || (self.bytes.starts_with(BITMAP_MARK)
                && u64::from(fields.u32_at(BITMAP_LENGTH_AT)) == self.length)
            || self
                .bytes
                .get(BEHIND_ITS_SIZE..)
                .is_some_and(|bytes| bytes.starts_with(COMPOUND_FILE))
    }
}

fn starts_with_one_of(name: &str, beginnings: &[&str]) -> bool {
    beginnings
        .iter()
        .any(|beginning| name.starts_with(beginning))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EntriesOfAHangulDocument(u32);

impl EntriesOfAHangulDocument {
    pub fn note(&mut self, name: &str) {
        for (at, known) in (0u32..).zip(ENTRIES_OF_A_DOCUMENT) {
            if name == known {
                self.0 |= 1u32.checked_shl(at).unwrap_or(0);
            }
        }
    }

    pub const fn show_a_document(self) -> bool {
        self.0.count_ones() >= ENTRIES_THAT_SHOW_A_DOCUMENT
    }
}
