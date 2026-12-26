use std::io::Write as _;

use flate2::Compression;
use flate2::write::ZlibEncoder;

pub const PACKAGE_MARK: &[u8] = b"InstallShield\0";
pub const PACKAGE_HEADER_BYTES: usize = 46;
pub const FILE_HEADER_BYTES: usize = 312;
const NAME_BYTES: usize = 260;
const LONGEST_NAME: usize = 259;
const SCRAMBLED_WITH: [u8; 4] = [0xec, 0xca, 0x79, 0xf8];
const KEY_STARTS_AGAIN_AFTER: usize = 1024;
const FIRST_NUMBER_AFTER_THE_NAME: u32 = 6;
const NUMBER_THE_MARK_ENDS_WITH: u32 = 1;

#[derive(Debug, Clone)]
pub struct EncodedFile {
    pub name: Vec<u8>,
    pub stream: Vec<u8>,
    pub declared_length: u64,
}

impl EncodedFile {
    #[must_use]
    pub fn holding(name: &str, contents: &[u8]) -> Self {
        Self::of_the_stream(name, zlib_stream(contents))
    }

    #[must_use]
    pub fn of_the_stream(name: &str, stream: Vec<u8>) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            declared_length: u64::try_from(stream.len()).unwrap_or(u64::MAX),
            stream,
        }
    }

    #[must_use]
    pub fn declaring(self, declared_length: u64) -> Self {
        Self {
            declared_length,
            ..self
        }
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = self.name.clone();
        bytes.resize(NAME_BYTES, 0);
        for number in [FIRST_NUMBER_AFTER_THE_NAME, 0] {
            bytes.extend(number.to_le_bytes());
        }
        bytes.extend(self.declared_length.to_le_bytes());
        for number in [0, NUMBER_THE_MARK_ENDS_WITH, 0, 0, 0, 0, 0, 0, 0] {
            bytes.extend(number.to_le_bytes());
        }
        bytes.extend(scrambled(&self.name, &self.stream));
        bytes
    }
}

#[must_use]
pub fn zlib_stream(contents: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    match encoder.write_all(contents) {
        Ok(()) => encoder.finish().unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

#[must_use]
pub fn scrambled(name: &[u8], stream: &[u8]) -> Vec<u8> {
    let key: Vec<u8> = name
        .iter()
        .take(LONGEST_NAME)
        .take_while(|byte| **byte != 0)
        .zip(SCRAMBLED_WITH.iter().cycle())
        .map(|(byte, with)| byte ^ with)
        .collect();
    if key.is_empty() {
        return stream.to_vec();
    }
    stream
        .chunks(KEY_STARTS_AGAIN_AFTER)
        .flat_map(|piece| {
            piece
                .iter()
                .zip(key.iter().cycle())
                .map(|(byte, with)| (byte ^ with).rotate_left(4))
                .collect::<Vec<_>>()
        })
        .collect()
}

#[must_use]
pub fn encoded_package(files: &[EncodedFile]) -> Vec<u8> {
    let count = u32::try_from(files.len()).unwrap_or(u32::MAX);
    encoded_package_declaring(count, files)
}

#[must_use]
pub fn encoded_package_declaring(count: u32, files: &[EncodedFile]) -> Vec<u8> {
    let mut bytes = PACKAGE_MARK.to_vec();
    bytes.extend(count.to_le_bytes());
    bytes.resize(PACKAGE_HEADER_BYTES, 0);
    for file in files {
        bytes.extend(file.bytes());
    }
    bytes
}

#[must_use]
pub fn stored_package(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut bytes = PACKAGE_MARK.to_vec();
    bytes.extend(u32::try_from(files.len()).unwrap_or(u32::MAX).to_le_bytes());
    bytes.resize(PACKAGE_HEADER_BYTES, 0);
    for (name, contents) in files {
        let mut header = name.as_bytes().to_vec();
        header.resize(NAME_BYTES + 8, 0);
        header.extend(length_of(contents).to_le_bytes());
        header.resize(FILE_HEADER_BYTES, 0);
        bytes.extend(header);
        bytes.extend_from_slice(contents);
    }
    bytes
}

pub const SETUP_STREAM_MARK: &[u8] = b"ISSetupStream\0";

#[must_use]
pub fn setup_stream(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut bytes = SETUP_STREAM_MARK.to_vec();
    bytes.extend(u16::try_from(files.len()).unwrap_or(u16::MAX).to_le_bytes());
    bytes.push(3);
    bytes.resize(PACKAGE_HEADER_BYTES, 0);
    for (name, contents) in files {
        let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let data = scrambled(name.as_bytes(), &zlib_stream(contents));
        bytes.extend(u32::try_from(wide.len()).unwrap_or(u32::MAX).to_le_bytes());
        bytes.extend(FIRST_NUMBER_AFTER_THE_NAME.to_le_bytes());
        bytes.extend([0; 2]);
        bytes.extend(u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        bytes.extend([0; 8]);
        bytes.extend([1, 0]);
        bytes.extend(wide);
        bytes.extend(data);
    }
    bytes
}

#[must_use]
pub fn record(name: &str, contents: &[u8]) -> Vec<u8> {
    record_at(name, "Disk1\\setup", contents)
}

#[must_use]
pub fn record_at(name: &str, path: &str, contents: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for text in [name, path, "1.0.0.0", &contents.len().to_string()] {
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
    }
    bytes.extend_from_slice(contents);
    bytes
}

fn length_of(contents: &[u8]) -> u64 {
    u64::try_from(contents.len()).unwrap_or(u64::MAX)
}

#[must_use]
pub fn records(files: &[(String, &[u8])]) -> Vec<u8> {
    files
        .iter()
        .flat_map(|(name, contents)| record(name, contents))
        .collect()
}
