use debar_platform::input::ObjectBytes;

use crate::little_endian::Fields;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::{
    Block, BlockKind, CommentCheck, CommentData, Content, Decoder, EntryData, EntryKind,
    FileHeader, LARGEST_COMMENT_READ, MainHeader, OldStyleComment, Read,
};
use crate::rar::names::rar4_name;
use crate::rar::present::bytes_present;

const BASE_HEADER: u16 = 7;
const MAIN_FIXED_HEADER: u64 = 13;
const OLD_COMMENT_HEADER: u16 = 13;
const FILE_FIELDS: usize = 32;
const LARGE_SIZE_FIELDS: usize = 8;

const MAIN: u8 = 0x73;
const FILE: u8 = 0x74;
const OLD_COMMENT: u8 = 0x75;
const OLD_SERVICE: u8 = 0x77;
const PROTECT: u8 = 0x78;
const SERVICE: u8 = 0x7a;
const END: u8 = 0x7b;

const ADDED_SIZE_FOLLOWS: u16 = 0x8000;

const VOLUME: u16 = 0x0001;
const HAS_OLD_COMMENT: u16 = 0x0002;
const HEADERS_ENCRYPTED: u16 = 0x0080;

const SPLIT_BEFORE: u16 = 0x0001;
const SPLIT_AFTER: u16 = 0x0002;
const ENCRYPTED: u16 = 0x0004;
const DIRECTORY_WINDOW: u16 = 0x00e0;
const LARGE: u16 = 0x0100;
const UNICODE_NAME: u16 = 0x0200;

const FIRST_VERSION_WITHOUT_DOS_DIRECTORIES: u8 = 20;
const DOS_DIRECTORY_ATTRIBUTE: u32 = 0x10;
const HOST_UNIX: u8 = 3;
const UNIX_FILE_TYPE: u32 = 0o170_000;
const UNIX_SYMBOLIC_LINK: u32 = 0o120_000;

const STORED: u8 = 0x30;
const BEST_METHOD: u8 = 0x35;
const LAST_VERSION: u8 = 29;
const UNKNOWN_SIZE_PART: u32 = 0xffff_ffff;
const LAST_SERVICE_METHOD: u8 = 5;

const COMMENT_NAME: &[u8] = b"CMT";

struct Header {
    bytes: Vec<u8>,
    present: usize,
}

impl Header {
    fn fields(&self) -> Fields<'_> {
        Fields::of(&self.bytes)
    }

    fn crc_holds(&self) -> bool {
        let read = self.bytes.get(2..self.present).unwrap_or_default();
        low_crc16(read) == self.fields().u16_at(0)
    }

    fn byte(&self, at: usize) -> u8 {
        self.bytes.get(at).copied().unwrap_or(0)
    }
}

pub fn block_at(object: &Object<'_>, at: u64) -> Result<Read, ModuleError> {
    if at >= object.length() {
        return Ok(Read::EndOfFile);
    }
    let base = zero_filled(object, at, BASE_HEADER)?;
    let header_size = base.fields().u16_at(5);
    if header_size < BASE_HEADER {
        return Ok(Read::Refused);
    }
    let header = zero_filled(object, at, header_size)?;
    let kind = header.byte(2);
    let flags = header.fields().u16_at(3);
    let header_end = at.saturating_add(u64::from(header_size));
    let added = match kind {
        FILE | SERVICE => packed_size(&header, flags),
        PROTECT | OLD_SERVICE => u64::from(header.fields().u32_at(7)),
        MAIN | OLD_COMMENT | END => 0,
        _ if flags & ADDED_SIZE_FOLLOWS != 0 => u64::from(header.fields().u32_at(7)),
        _ => 0,
    };
    let next_at = header_end.checked_add(added).unwrap_or(0);
    if next_at <= at {
        return Ok(Read::Refused);
    }
    let kind = match kind {
        MAIN => BlockKind::Main(main_header(object, at, flags)?),
        END => BlockKind::End,
        FILE => BlockKind::File(file_header(&header, flags, header_end)),
        SERVICE => service_block(&header, flags, header_end),
        _ => BlockKind::Other,
    };
    Ok(Read::Block(Block {
        kind,
        next_at,
        cut_short: header.present < header.bytes.len(),
        crc_holds: header.crc_holds(),
    }))
}

fn zero_filled(object: &Object<'_>, at: u64, length: u16) -> Result<Header, ModuleError> {
    let mut bytes = bytes_present(object, at, u64::from(length))?;
    let present = bytes.len();
    bytes.resize(usize::from(length), 0);
    Ok(Header { bytes, present })
}

fn packed_size(header: &Header, flags: u16) -> u64 {
    let low = u64::from(header.fields().u32_at(7));
    if flags & LARGE == 0 {
        return low;
    }
    u64::from(header.fields().u32_at(FILE_FIELDS)) << 32 | low
}

fn main_header(object: &Object<'_>, at: u64, flags: u16) -> Result<MainHeader, ModuleError> {
    let old_style_comment = if flags & HAS_OLD_COMMENT == 0 {
        None
    } else {
        Some(old_style_comment(
            object,
            at.saturating_add(MAIN_FIXED_HEADER),
        )?)
    };
    Ok(MainHeader {
        headers_encrypted: flags & HEADERS_ENCRYPTED != 0,
        volume: flags & VOLUME != 0,
        old_style_comment,
    })
}

fn old_style_comment(object: &Object<'_>, at: u64) -> Result<OldStyleComment, ModuleError> {
    let header = zero_filled(object, at, OLD_COMMENT_HEADER)?;
    let size = header.fields().u16_at(5);
    if header.byte(2) != OLD_COMMENT || size < OLD_COMMENT_HEADER || !header.crc_holds() {
        return Ok(OldStyleComment::Refused);
    }
    let version = header.byte(9);
    let method = header.byte(10);
    let content = if method == STORED {
        Content::Stored
    } else if (15..=LAST_VERSION).contains(&version) && method <= BEST_METHOD {
        Content::Compressed(decoder_of(version))
    } else {
        return Ok(OldStyleComment::Refused);
    };
    let packed_size = u64::from(size.saturating_sub(OLD_COMMENT_HEADER));
    Ok(OldStyleComment::Readable(CommentData {
        data: EntryData {
            at: at.saturating_add(u64::from(OLD_COMMENT_HEADER)),
            packed_size,
            declared_size: Some(if content == Content::Stored {
                packed_size
            } else {
                u64::from(header.fields().u16_at(7))
            }),
            content,
        },
        encrypted: false,
        check: CommentCheck::LowCrc16(header.fields().u16_at(11)),
        refused_by_its_header: false,
    }))
}

struct FileFields {
    data: EntryData,
    name_field: Vec<u8>,
    encrypted: bool,
    version: u8,
    host: u8,
    attributes: u32,
    method: u8,
    crc: u32,
}

fn file_fields(header: &Header, flags: u16, data_at: u64) -> FileFields {
    let fields = header.fields();
    let unpacked_low = fields.u32_at(11);
    let (unpacked_size, name_at) = if flags & LARGE == 0 {
        (
            (unpacked_low != UNKNOWN_SIZE_PART).then_some(u64::from(unpacked_low)),
            FILE_FIELDS,
        )
    } else {
        let unpacked_high = fields.u32_at(FILE_FIELDS.saturating_add(4));
        let unknown = unpacked_low == UNKNOWN_SIZE_PART && unpacked_high == UNKNOWN_SIZE_PART;
        (
            (!unknown).then_some(u64::from(unpacked_high) << 32 | u64::from(unpacked_low)),
            FILE_FIELDS.saturating_add(LARGE_SIZE_FIELDS),
        )
    };
    let name_length = usize::from(fields.u16_at(26));
    let name_end = name_at.saturating_add(name_length).min(header.bytes.len());
    let version = header.byte(24);
    let method = header.byte(25);
    FileFields {
        data: EntryData {
            at: data_at,
            packed_size: packed_size(header, flags),
            declared_size: unpacked_size,
            content: content_of(version, method),
        },
        name_field: header
            .bytes
            .get(name_at..name_end)
            .unwrap_or_default()
            .to_vec(),
        encrypted: flags & ENCRYPTED != 0,
        version,
        host: header.byte(15),
        method,
        crc: fields.u32_at(16),
        attributes: fields.u32_at(28),
    }
}

fn file_header(header: &Header, flags: u16, data_at: u64) -> FileHeader {
    let fields = file_fields(header, flags, data_at);
    let directory = flags & DIRECTORY_WINDOW == DIRECTORY_WINDOW
        || (fields.version < FIRST_VERSION_WITHOUT_DOS_DIRECTORIES
            && fields.attributes & DOS_DIRECTORY_ATTRIBUTE != 0);
    let entry = if directory {
        EntryKind::Directory
    } else if fields.host == HOST_UNIX && fields.attributes & UNIX_FILE_TYPE == UNIX_SYMBOLIC_LINK {
        EntryKind::Link
    } else {
        EntryKind::File
    };
    FileHeader {
        name: rar4_name(&fields.name_field, flags & UNICODE_NAME != 0),
        data: fields.data,
        encrypted: fields.encrypted,
        entry,
        split_before: flags & SPLIT_BEFORE != 0,
        split_after: flags & SPLIT_AFTER != 0,
    }
}

fn service_block(header: &Header, flags: u16, data_at: u64) -> BlockKind {
    let fields = file_fields(header, flags, data_at);
    let name_end = fields
        .name_field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(fields.name_field.len());
    if fields.name_field.get(..name_end) != Some(COMMENT_NAME) {
        return BlockKind::Other;
    }
    BlockKind::Comment(CommentData {
        data: fields.data,
        encrypted: fields.encrypted,
        check: CommentCheck::Crc32(fields.crc),
        refused_by_its_header: fields.method.saturating_sub(STORED) > LAST_SERVICE_METHOD
            || fields.version > LAST_VERSION
            || fields.data.size_passed() > LARGEST_COMMENT_READ,
    })
}

fn decoder_of(version: u8) -> Decoder {
    match version {
        13..=15 => Decoder::Rar15,
        20 | 26 => Decoder::Rar20,
        29 => Decoder::Rar29,
        _ => Decoder::NothingDecoded,
    }
}

fn content_of(version: u8, method: u8) -> Content {
    if method == STORED {
        Content::Stored
    } else if (13..=LAST_VERSION).contains(&version) {
        Content::Compressed(decoder_of(version))
    } else {
        Content::Refused
    }
}

fn low_crc16(bytes: &[u8]) -> u16 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    u16::try_from(crc.sum() & 0xffff).unwrap_or(0)
}
