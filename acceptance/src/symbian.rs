use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

pub const IDENTIFIES_AN_OLD_PACKAGE: u32 = 0x1000_0419;
pub const IDENTIFIES_A_PACKAGE_OF_FIELDS: u32 = 0x1020_1a7a;
pub const FILE_TYPE_OF_A_NESTED_PACKAGE: u32 = 6;
pub const STANDARD_FILE_TYPE: u32 = 0;

pub const CONTROLLER_CHECK_FIELD: u32 = 34;
pub const DATA_CHECK_FIELD: u32 = 35;
pub const PACKED_FIELD: u32 = 3;
pub const ARRAY_FIELD: u32 = 2;
pub const CONTENTS_FIELD: u32 = 12;
pub const DATA_FIELD: u32 = 30;
pub const DATA_UNIT_FIELD: u32 = 31;
pub const FILE_DATA_FIELD: u32 = 32;

const FIRST_VERSION: u32 = 100;
const LATER_VERSION: u32 = 200;
const FIRST_HEADER_BYTES: usize = 68;
const LATER_HEADER_BYTES: usize = 100;
const FILES_ARE_NOT_PACKED: u16 = 0x0008;
const FILE_RECORD: u32 = 0;
const FILE_RECORD_FOR_EACH_LANGUAGE: u32 = 1;
const OPTIONS_RECORD: u32 = 2;
const IF_RECORD: u32 = 3;
const ELSE_RECORD: u32 = 5;
const END_IF_RECORD: u32 = 6;
const BYTES_AFTER_THE_OPTIONS: usize = 16;
const NAMED_TYPE: &[u8] = b"application/x-test";
const PADDED_TO: usize = 4;
const LONG_LENGTH: u32 = 1 << 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edition {
    First,
    Later,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packing {
    Compressed,
    Stored,
}

#[must_use]
pub fn zlib_stream(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(contents)
        .and_then(|()| encoder.finish())
        .unwrap_or_default()
}

fn word(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap_or(u32::MAX).to_le_bytes()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[derive(Debug, Clone)]
pub enum OldRecord {
    File { file_type: u32, contents: Vec<u8> },
    FileForEachLanguage { contents: Vec<Vec<u8>> },
    Options { count: u32 },
    If { condition: Vec<u8> },
    Else,
    EndIf,
}

impl OldRecord {
    #[must_use]
    pub fn file(contents: &[u8]) -> Self {
        Self::File {
            file_type: STANDARD_FILE_TYPE,
            contents: contents.to_vec(),
        }
    }

    #[must_use]
    pub fn nested_package(package: &[u8]) -> Self {
        Self::File {
            file_type: FILE_TYPE_OF_A_NESTED_PACKAGE,
            contents: package.to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Certificates {
    pub bytes_before: usize,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct OldSymbianPackage {
    pub edition: Edition,
    pub packing: Packing,
    pub languages: u16,
    pub target_name: Vec<u8>,
    pub capabilities: Vec<(u32, u32)>,
    pub certificates: Option<Certificates>,
    pub records: Vec<OldRecord>,
}

struct Behind {
    starts_at: usize,
    bytes: Vec<u8>,
}

impl Behind {
    fn put(&mut self, bytes: &[u8]) -> usize {
        let at = self.starts_at.saturating_add(self.bytes.len());
        self.bytes.extend_from_slice(bytes);
        at
    }
}

impl OldSymbianPackage {
    #[must_use]
    pub fn holding(files: &[&[u8]]) -> Self {
        Self {
            edition: Edition::Later,
            packing: Packing::Compressed,
            languages: 1,
            target_name: utf16("!:\\system\\apps\\file.app"),
            capabilities: Vec::new(),
            certificates: None,
            records: files.iter().map(|file| OldRecord::file(file)).collect(),
        }
    }

    #[must_use]
    pub fn header_bytes(&self) -> usize {
        match self.edition {
            Edition::First => FIRST_HEADER_BYTES,
            Edition::Later => LATER_HEADER_BYTES,
        }
    }

    fn is_packed(&self) -> bool {
        self.packing == Packing::Compressed && self.edition == Edition::Later
    }

    #[must_use]
    pub fn stored_form(&self, contents: &[u8]) -> Vec<u8> {
        if self.is_packed() && !contents.is_empty() {
            zlib_stream(contents)
        } else {
            contents.to_vec()
        }
    }

    fn file_record_bytes(&self, versions: usize) -> usize {
        let each = match self.edition {
            Edition::First => 8,
            Edition::Later => 12,
        };
        let type_named = match self.edition {
            Edition::First => 0,
            Edition::Later => 8,
        };
        versions
            .saturating_mul(each)
            .saturating_add(28)
            .saturating_add(type_named)
    }

    fn record_bytes(&self, record: &OldRecord) -> usize {
        match record {
            OldRecord::File { .. } => self.file_record_bytes(1),
            OldRecord::FileForEachLanguage { contents } => self.file_record_bytes(contents.len()),
            OldRecord::Options { count } => usize::try_from(*count)
                .unwrap_or(0)
                .saturating_mul(usize::from(self.languages))
                .saturating_mul(8)
                .saturating_add(8 + BYTES_AFTER_THE_OPTIONS),
            OldRecord::If { condition } => condition.len().saturating_add(8),
            OldRecord::Else | OldRecord::EndIf => 4,
        }
    }

    fn file_record(
        &self,
        kind: u32,
        file_type: u32,
        versions: &[&[u8]],
        behind: &mut Behind,
    ) -> Vec<u8> {
        let source = utf16("C:\\build\\file.app");
        let mut record = Vec::new();
        record.extend(kind.to_le_bytes());
        record.extend(file_type.to_le_bytes());
        record.extend(0u32.to_le_bytes());
        for name in [&source, &self.target_name] {
            record.extend(word(name.len()));
            record.extend(word(behind.put(name)));
        }
        let stored: Vec<Vec<u8>> = versions
            .iter()
            .map(|contents| self.stored_form(contents))
            .collect();
        for data in &stored {
            record.extend(word(data.len()));
        }
        for data in &stored {
            record.extend(word(behind.put(data)));
        }
        if self.edition == Edition::Later {
            for contents in versions {
                record.extend(word(contents.len()));
            }
            record.extend(word(NAMED_TYPE.len()));
            record.extend(word(behind.put(NAMED_TYPE)));
        }
        record
    }

    fn record(&self, record: &OldRecord, behind: &mut Behind) -> Vec<u8> {
        match record {
            OldRecord::File {
                file_type,
                contents,
            } => self.file_record(FILE_RECORD, *file_type, &[contents], behind),
            OldRecord::FileForEachLanguage { contents } => {
                let versions: Vec<&[u8]> = contents.iter().map(Vec::as_slice).collect();
                self.file_record(
                    FILE_RECORD_FOR_EACH_LANGUAGE,
                    STANDARD_FILE_TYPE,
                    &versions,
                    behind,
                )
            }
            OldRecord::Options { count } => {
                let mut bytes = [OPTIONS_RECORD.to_le_bytes(), count.to_le_bytes()].concat();
                for _ in 0..u64::from(*count).saturating_mul(u64::from(self.languages)) {
                    let name = utf16("option");
                    bytes.extend(word(name.len()));
                    bytes.extend(word(behind.put(&name)));
                }
                bytes.resize(bytes.len().saturating_add(BYTES_AFTER_THE_OPTIONS), 0);
                bytes
            }
            OldRecord::If { condition } => [
                IF_RECORD.to_le_bytes().as_slice(),
                &word(condition.len()),
                condition,
            ]
            .concat(),
            OldRecord::Else => ELSE_RECORD.to_le_bytes().to_vec(),
            OldRecord::EndIf => END_IF_RECORD.to_le_bytes().to_vec(),
        }
    }

    #[must_use]
    pub fn records_at(&self) -> usize {
        self.header_bytes()
            .saturating_add(usize::from(self.languages).saturating_mul(2))
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let records_at = self.records_at();
        let records_bytes: usize = self
            .records
            .iter()
            .map(|record| self.record_bytes(record))
            .fold(0, usize::saturating_add);
        let mut behind = Behind {
            starts_at: records_at.saturating_add(records_bytes),
            bytes: Vec::new(),
        };
        let records: Vec<u8> = self
            .records
            .iter()
            .flat_map(|record| self.record(record, &mut behind))
            .collect();
        let name = utf16("Test package");
        let name_places: Vec<usize> = (0..self.languages).map(|_| behind.put(&name)).collect();
        let lengths = (0..self.languages).flat_map(|_| word(name.len()));
        let names: Vec<u8> = lengths
            .chain(name_places.iter().flat_map(|place| word(*place)))
            .collect();
        let names_at = behind.put(&names);
        let keys = self.capabilities.iter().map(|(key, _)| key);
        let values = self.capabilities.iter().map(|(_, value)| value);
        let capabilities: Vec<u8> = keys
            .chain(values)
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let capabilities_at = behind.put(&capabilities);
        let certificates_at = self.certificates.as_ref().map_or(0, |certificates| {
            behind.put(&vec![0; certificates.bytes_before]);
            behind.put(&certificates.bytes)
        });
        let capabilities = u16::try_from(self.capabilities.len()).unwrap_or(u16::MAX);

        let mut file = Vec::new();
        for identifier in [
            0x1000_abcd,
            0x1000_006d,
            IDENTIFIES_AN_OLD_PACKAGE,
            0x1234_5678,
        ] {
            file.extend(u32::to_le_bytes(identifier));
        }
        let flags = if self.is_packed() {
            0
        } else {
            FILES_ARE_NOT_PACKED
        };
        let version = match self.edition {
            Edition::First => FIRST_VERSION,
            Edition::Later => LATER_VERSION,
        };
        let files = u16::try_from(self.records.len()).unwrap_or(u16::MAX);
        for half in [0, self.languages, files, 0, 0, 0, 0, capabilities] {
            file.extend(half.to_le_bytes());
        }
        file.extend(version.to_le_bytes());
        for half in [flags, 0, 1, 0] {
            file.extend(half.to_le_bytes());
        }
        for place in [
            0,
            self.header_bytes(),
            records_at,
            0,
            certificates_at,
            names_at,
            0,
            capabilities_at,
        ] {
            file.extend(word(place));
        }
        file.truncate(self.header_bytes());
        file.resize(self.header_bytes(), 0);
        for _ in 0..self.languages {
            file.extend(1u16.to_le_bytes());
        }
        file.extend(records);
        file.extend(behind.bytes);
        file
    }
}

fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.resize(bytes.len().next_multiple_of(PADDED_TO), 0);
    bytes
}

#[must_use]
pub fn element(value: &[u8]) -> Vec<u8> {
    padded([word(value.len()).as_slice(), value].concat())
}

#[must_use]
pub fn long_element(value: &[u8]) -> Vec<u8> {
    let length = u64::try_from(value.len()).unwrap_or(u64::MAX);
    let low = u32::try_from(length & u64::from(LONG_LENGTH - 1)).unwrap_or(0) | LONG_LENGTH;
    let high = u32::try_from(length >> 31).unwrap_or(u32::MAX);
    padded([low.to_le_bytes().as_slice(), &high.to_le_bytes(), value].concat())
}

#[must_use]
pub fn field(kind: u32, value: &[u8]) -> Vec<u8> {
    [kind.to_le_bytes().as_slice(), &element(value)].concat()
}

#[must_use]
pub fn array_of(kind: u32, elements: &[Vec<u8>]) -> Vec<u8> {
    let mut value = kind.to_le_bytes().to_vec();
    for one in elements {
        value.extend(element(one));
    }
    field(ARRAY_FIELD, &value)
}

#[must_use]
pub fn packed_value(contents: &[u8], packing: Packing) -> Vec<u8> {
    let (how, data) = match packing {
        Packing::Compressed => (1u32, zlib_stream(contents)),
        Packing::Stored => (0u32, contents.to_vec()),
    };
    let declared = u64::try_from(contents.len()).unwrap_or(u64::MAX);
    [how.to_le_bytes().as_slice(), &declared.to_le_bytes(), &data].concat()
}

#[must_use]
pub fn packed_field(contents: &[u8], packing: Packing) -> Vec<u8> {
    field(PACKED_FIELD, &packed_value(contents, packing))
}

#[must_use]
pub fn data_unit(files: &[Vec<u8>]) -> Vec<u8> {
    array_of(FILE_DATA_FIELD, files)
}

#[must_use]
pub fn data_field(units: &[Vec<u8>]) -> Vec<u8> {
    field(DATA_FIELD, &array_of(DATA_UNIT_FIELD, units))
}

#[must_use]
pub fn package_identifiers() -> Vec<u8> {
    [IDENTIFIES_A_PACKAGE_OF_FIELDS, 0, 0x2000_1234, 0x5a5a_5a5a]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}

#[must_use]
pub fn package_with_contents(contents: &[u8]) -> Vec<u8> {
    [package_identifiers(), field(CONTENTS_FIELD, contents)].concat()
}

#[derive(Debug, Clone)]
pub struct SymbianPackageOfFields {
    pub controller: Vec<u8>,
    pub units: Vec<Vec<Vec<u8>>>,
    pub packing: Packing,
    pub has_long_lengths: bool,
}

impl SymbianPackageOfFields {
    #[must_use]
    pub fn holding(controller: &[u8], files: &[&[u8]]) -> Self {
        Self {
            controller: controller.to_vec(),
            units: vec![files.iter().map(|file| file.to_vec()).collect()],
            packing: Packing::Compressed,
            has_long_lengths: false,
        }
    }

    #[must_use]
    pub fn contents(&self) -> Vec<u8> {
        let units: Vec<Vec<u8>> = self
            .units
            .iter()
            .map(|files| {
                let files: Vec<Vec<u8>> = files
                    .iter()
                    .map(|file| packed_field(file, self.packing))
                    .collect();
                data_unit(&files)
            })
            .collect();
        [
            field(CONTROLLER_CHECK_FIELD, b"cc"),
            field(DATA_CHECK_FIELD, b"dc"),
            packed_field(&self.controller, self.packing),
            data_field(&units),
        ]
        .concat()
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        if !self.has_long_lengths {
            return package_with_contents(&self.contents());
        }
        let contents = long_element(&self.contents());
        [
            package_identifiers(),
            CONTENTS_FIELD.to_le_bytes().to_vec(),
            contents,
        ]
        .concat()
    }
}
