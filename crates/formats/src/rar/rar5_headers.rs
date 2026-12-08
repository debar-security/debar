use debar_platform::input::ObjectBytes;

use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::{
    Block, BlockKind, CommentCheck, CommentData, Content, Decoder, EntryData, EntryKind,
    FileHeader, LARGEST_COMMENT_READ, MainHeader, Read,
};
use crate::rar::names::{Rar5Host, rar5_name};
use crate::rar::present::bytes_present;

const CRC_BYTES: usize = 4;
const FIRST_READ_LENGTH: u64 = 7;
const LONGEST_NUMBER_BYTES: usize = 10;

const MAIN: u64 = 1;
const FILE: u64 = 2;
const SERVICE: u64 = 3;
const ENCRYPTION: u64 = 4;
const END: u64 = 5;

const HAS_EXTRA: u64 = 0x01;
const HAS_DATA: u64 = 0x02;
const SPLIT_BEFORE: u64 = 0x08;
const SPLIT_AFTER: u64 = 0x10;

const VOLUME: u64 = 0x01;

const DIRECTORY: u64 = 0x01;
const TIME_PRESENT: u64 = 0x02;
const CRC_PRESENT: u64 = 0x04;
const SIZE_UNKNOWN: u64 = 0x08;

const HOST_WINDOWS: u64 = 0;

const ENCRYPTION_RECORD: u64 = 1;
const DECRYPTED_ENCRYPTION_VERSION: u64 = 0;
const VERSION_RECORD: u64 = 4;
const REDIRECTION_RECORD: u64 = 5;

const COMPRESSION_VERSION_BITS: u64 = 0x3f;
const METHOD_SHIFT: u32 = 7;
const METHOD_BITS: u64 = 0x07;
const RAR5_COMPRESSION: u64 = 0;
const RAR7_COMPRESSION: u64 = 1;
const LAST_SERVICE_METHOD: u64 = 5;

const COMMENT_NAME: &[u8] = b"CMT";

struct Numbers<'h> {
    bytes: &'h [u8],
    at: usize,
}

impl<'h> Numbers<'h> {
    const fn of(bytes: &'h [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn number(&mut self) -> u64 {
        self.terminated_number().unwrap_or_else(|| {
            self.at = self.bytes.len();
            0
        })
    }

    fn terminated_number(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for index in 0..LONGEST_NUMBER_BYTES {
            let byte = *self.bytes.get(self.at.checked_add(index)?)?;
            let shift = u32::try_from(index.checked_mul(7)?).ok()?;
            value |= u64::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
            if byte & 0x80 == 0 {
                self.at = self.at.checked_add(index)?.checked_add(1)?;
                return Some(value);
            }
        }
        None
    }

    fn u32(&mut self) -> u32 {
        let mut field = [0u8; 4];
        for byte in &mut field {
            *byte = self.bytes.get(self.at).copied().unwrap_or(0);
            self.at = self.at.saturating_add(1);
        }
        u32::from_le_bytes(field)
    }

    fn bytes(&mut self, length: u64) -> &'h [u8] {
        let start = self.at.min(self.bytes.len());
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| start.checked_add(length))
            .map_or(self.bytes.len(), |end| end.min(self.bytes.len()));
        self.at = end;
        self.bytes.get(start..end).unwrap_or_default()
    }
}

pub fn block_at(object: &Object<'_>, at: u64) -> Result<Read, ModuleError> {
    let left = object.length().saturating_sub(at);
    if left == 0 {
        return Ok(Read::EndOfFile);
    }
    if left < FIRST_READ_LENGTH {
        return Ok(Read::Refused);
    }
    let first = bytes_present(object, at, FIRST_READ_LENGTH)?;
    let mut size_field = Numbers::of(first.get(CRC_BYTES..).unwrap_or_default());
    let Some(header_size) = size_field.terminated_number().filter(|size| *size != 0) else {
        return Ok(Read::Refused);
    };
    let prefix = CRC_BYTES.saturating_add(size_field.at);
    let Some(block_size) = u64::try_from(prefix)
        .ok()
        .and_then(|prefix| prefix.checked_add(header_size))
    else {
        return Ok(Read::Refused);
    };
    if block_size > left {
        return Ok(Read::Refused);
    }
    let block = bytes_present(object, at, block_size)?;
    let crc_holds = block.get(..CRC_BYTES).is_some_and(|stored| {
        stored == crc32(block.get(CRC_BYTES..).unwrap_or_default()).to_le_bytes()
    });
    let header = block.get(prefix..).unwrap_or_default();
    let header_end = at.saturating_add(block_size);
    Ok(
        parsed(header, header_end, block_size).map_or(Read::Refused, |(kind, next_at)| {
            Read::Block(Block {
                kind,
                next_at,
                cut_short: false,
                crc_holds,
            })
        }),
    )
}

fn parsed(header: &[u8], header_end: u64, block_size: u64) -> Option<(BlockKind, u64)> {
    let mut fields = Numbers::of(header);
    let kind = fields.number();
    let flags = fields.number();
    let extra_size = if flags & HAS_EXTRA == 0 {
        0
    } else {
        fields.number()
    };
    if extra_size >= block_size {
        return None;
    }
    let data_size = if flags & HAS_DATA == 0 {
        0
    } else {
        fields.number()
    };
    let next_at = header_end.checked_add(data_size)?;
    let extra_at = header
        .len()
        .saturating_sub(usize::try_from(extra_size).ok()?);
    let extra = header.get(extra_at..).unwrap_or_default();
    let kind = match kind {
        MAIN => {
            let archive_flags = fields.number();
            BlockKind::Main(MainHeader {
                headers_encrypted: false,
                volume: archive_flags & VOLUME != 0,
                old_style_comment: None,
            })
        }
        ENCRYPTION => BlockKind::HeadersEncrypted,
        END => BlockKind::End,
        FILE => {
            BlockKind::File(file_fields(&mut fields, extra, header_end, data_size, flags).header)
        }
        SERVICE => {
            let entry = file_fields(&mut fields, extra, header_end, data_size, flags);
            if entry.stored_name == COMMENT_NAME {
                BlockKind::Comment(CommentData {
                    data: entry.header.data,
                    encrypted: entry.header.encrypted,
                    check: entry
                        .crc
                        .map_or(CommentCheck::Unchecked, CommentCheck::Crc32),
                    refused_by_its_header: entry.method > LAST_SERVICE_METHOD
                        || entry.version != RAR5_COMPRESSION
                        || entry.header.data.size_passed() > LARGEST_COMMENT_READ,
                })
            } else {
                BlockKind::Other
            }
        }
        _ => BlockKind::Other,
    };
    Some((kind, next_at))
}

struct FileFields<'h> {
    header: FileHeader,
    stored_name: &'h [u8],
    crc: Option<u32>,
    version: u64,
    method: u64,
}

fn file_fields<'h>(
    fields: &mut Numbers<'h>,
    extra: &[u8],
    data_at: u64,
    data_size: u64,
    flags: u64,
) -> FileFields<'h> {
    let file_flags = fields.number();
    let unpacked_size = fields.number();
    let _attributes = fields.number();
    if file_flags & TIME_PRESENT != 0 {
        fields.u32();
    }
    let crc = (file_flags & CRC_PRESENT != 0).then(|| fields.u32());
    let compression = fields.number();
    let host = fields.number();
    let name_length = fields.number();
    let stored_name = fields.bytes(name_length);
    let records = Records::of(extra);
    let host = if host == HOST_WINDOWS {
        Rar5Host::Windows
    } else {
        Rar5Host::Other
    };
    let entry = if file_flags & DIRECTORY != 0 {
        EntryKind::Directory
    } else if records.redirected {
        EntryKind::Link
    } else {
        EntryKind::File
    };
    let version = compression & COMPRESSION_VERSION_BITS;
    let method = (compression >> METHOD_SHIFT) & METHOD_BITS;
    FileFields {
        header: FileHeader {
            name: rar5_name(stored_name, host, records.version),
            data: EntryData {
                at: data_at,
                packed_size: data_size,
                declared_size: (file_flags & SIZE_UNKNOWN == 0).then_some(unpacked_size),
                content: content_of(version, method),
            },
            encrypted: records.encrypted,
            entry,
            split_before: flags & SPLIT_BEFORE != 0,
            split_after: flags & SPLIT_AFTER != 0,
        },
        stored_name,
        crc,
        version,
        method,
    }
}

const fn content_of(version: u64, method: u64) -> Content {
    if method == 0 {
        Content::Stored
    } else if version == RAR5_COMPRESSION || version == RAR7_COMPRESSION {
        Content::Compressed(Decoder::Rar50)
    } else {
        Content::Refused
    }
}

#[derive(Default)]
struct Records {
    encrypted: bool,
    version: Option<u64>,
    redirected: bool,
}

impl Records {
    fn of(extra: &[u8]) -> Self {
        let mut found = Self::default();
        let mut records = Numbers::of(extra);
        while records.at < extra.len() {
            let size = records.number();
            let record = records.bytes(size);
            if record.is_empty() {
                break;
            }
            let mut fields = Numbers::of(record);
            match fields.number() {
                ENCRYPTION_RECORD => {
                    found.encrypted |= fields.number() == DECRYPTED_ENCRYPTION_VERSION;
                }
                VERSION_RECORD => {
                    let _flags = fields.number();
                    found.version = Some(fields.number());
                }
                REDIRECTION_RECORD => found.redirected = true,
                _ => {}
            }
        }
        found
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}
