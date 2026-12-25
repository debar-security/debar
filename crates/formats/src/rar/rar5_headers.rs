use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::rar::blake2sp::Blake2spDigest;
use crate::rar::content_check::ListedCheck;
use crate::rar::headers::{
    Block, BlockKind, CommentCharacters, CommentData, Content, Decoder, Encryption, EntryData,
    EntryKind, FieldsHeld, FileHeader, HeaderCheck, LARGEST_COMMENT_READ, MainHeader, Obscured,
    Rar5Compression, Rar5Distances, Read, Refusal, ServiceData, service_block_named,
};
use crate::rar::names::{LONGEST_NAME_FIELD, Rar5Host, rar5_name};
use crate::rar::present::bytes_present;
use crate::rar::rar5_declared_fields::holds_every_declared_field;

const CRC_BYTES: usize = 4;
const FIRST_READ_LENGTH: u64 = 7;
const LARGEST_HEADER: u64 = 0x1f_ffff;

pub const MAIN: u64 = 1;
pub const FILE: u64 = 2;
pub const SERVICE: u64 = 3;
pub const ENCRYPTION: u64 = 4;
pub const END: u64 = 5;

pub const HAS_EXTRA: u64 = 0x01;
pub const HAS_DATA: u64 = 0x02;
const SPLIT_BEFORE: u64 = 0x08;
const SPLIT_AFTER: u64 = 0x10;

const VOLUME: u64 = 0x01;
const SOLID_ARCHIVE: u64 = 0x04;
pub const VOLUME_NUMBER_PRESENT: u64 = 0x02;

const DIRECTORY: u64 = 0x01;
pub const TIME_PRESENT: u64 = 0x02;
pub const CRC_PRESENT: u64 = 0x04;
const SIZE_UNKNOWN: u64 = 0x08;

const HOST_WINDOWS: u64 = 0;

pub const ENCRYPTION_RECORD: u64 = 1;
const DECRYPTED_ENCRYPTION_VERSION: u64 = 0;
pub const HASH_RECORD: u64 = 2;
pub const BLAKE2SP: u64 = 0;
pub const BLAKE2SP_BYTES: u64 = 32;
pub const VERSION_RECORD: u64 = 4;
pub const REDIRECTION_RECORD: u64 = 5;
pub const SERVICE_DATA_RECORD: u64 = 7;
const SMALLEST_RECORD: usize = 2;

const COMPRESSION_VERSION_BITS: u64 = 0x3f;
const SOLID: u64 = 0x40;
const DICTIONARY_SHIFT: u32 = 10;
const DICTIONARY_BITS: u64 = 0x0f;
const SMALLEST_DICTIONARY: u64 = 128 * 1024;
const METHOD_SHIFT: u32 = 7;
const METHOD_BITS: u64 = 0x07;
const RAR5_COMPRESSION: u64 = 0;
const RAR7_COMPRESSION: u64 = 1;
const RAR7_DICTIONARY_BITS: u64 = 0x1f;
const DICTIONARY_FRACTION_SHIFT: u32 = 15;
const DICTIONARY_FRACTION_BITS: u64 = 0x1f;
const DICTIONARY_FRACTIONS: u64 = 32;
const RAR5_ALGORITHM: u64 = 0x10_0000;
const LAST_SERVICE_METHOD: u64 = 5;

const COMMENT_NAME: &[u8] = b"CMT";

const SHORTEST_BLOCK: u64 = 7;
const VINT_PAYLOAD_BITS: u32 = 7;
const VINT_CONTINUES: u8 = 0x80;
const BITS_IN_A_NUMBER: u32 = 64;

struct HeaderReader<'h> {
    bytes: &'h [u8],
    at: usize,
    fields_end: Option<usize>,
    fields_missing: bool,
}

impl<'h> HeaderReader<'h> {
    const fn of(bytes: &'h [u8]) -> Self {
        Self {
            bytes,
            at: 0,
            fields_end: None,
            fields_missing: false,
        }
    }

    fn record(&self, size: usize) -> Self {
        Self {
            bytes: self.bytes.get(self.at..).unwrap_or_default(),
            at: 0,
            fields_end: Some(size),
            fields_missing: false,
        }
    }

    fn read_within_the_fields(&mut self) {
        if self.fields_end.is_some_and(|end| self.at > end) {
            self.fields_missing = true;
        }
    }

    const fn left(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    fn number(&mut self) -> u64 {
        let mut value = 0u64;
        let mut shift = 0u32;
        while shift < BITS_IN_A_NUMBER {
            let Some(byte) = self.bytes.get(self.at).copied() else {
                break;
            };
            self.at = self.at.saturating_add(1);
            value = value.wrapping_add(u64::from(byte & !VINT_CONTINUES).wrapping_shl(shift));
            if byte & VINT_CONTINUES == 0 {
                self.read_within_the_fields();
                return value;
            }
            shift = shift.saturating_add(VINT_PAYLOAD_BITS);
        }
        self.fields_missing = true;
        0
    }

    fn u32(&mut self) -> u32 {
        let field = self
            .at
            .checked_add(4)
            .and_then(|end| self.bytes.get(self.at..end));
        let Some(field) = field.and_then(|field| <[u8; 4]>::try_from(field).ok()) else {
            self.fields_missing = true;
            return 0;
        };
        self.at = self.at.saturating_add(4);
        self.read_within_the_fields();
        u32::from_le_bytes(field)
    }

    fn bytes(&mut self, length: u64) -> &'h [u8] {
        let wanted = usize::try_from(length).unwrap_or(usize::MAX);
        let taken = wanted.min(self.left());
        if taken < wanted {
            self.fields_missing = true;
        }
        let start = self.at;
        self.at = self.at.saturating_add(taken);
        self.read_within_the_fields();
        self.bytes.get(start..self.at).unwrap_or_default()
    }
}

const CRC_LENGTH: u64 = 4;
const SIZE_FIELD_BYTES_READ: u64 = FIRST_READ_LENGTH - CRC_LENGTH;
const END_HEADER_NUMBERS: u64 = 3;
const COPY_START_BYTES_READ: u64 = CRC_LENGTH + 4 * 10;

pub fn ends_with_an_end_block(object: &Object<'_>) -> Result<bool, InputError> {
    let length = object.length();
    let bytes_in_a_number = u64::from(BITS_IN_A_NUMBER.div_ceil(VINT_PAYLOAD_BITS));
    let header_bytes = END_HEADER_NUMBERS.saturating_mul(bytes_in_a_number);
    let tail_length = CRC_LENGTH
        .saturating_add(SIZE_FIELD_BYTES_READ)
        .saturating_add(header_bytes);
    let tail_at = length.saturating_sub(tail_length);
    let tail = bytes_present(object, tail_at, tail_length)?;
    for header_size in 1..=header_bytes {
        for size_bytes in 1..=SIZE_FIELD_BYTES_READ {
            let block_length = CRC_LENGTH
                .saturating_add(size_bytes)
                .saturating_add(header_size);
            let Some(at) = length.checked_sub(block_length) else {
                continue;
            };
            let size_field = at
                .saturating_add(CRC_LENGTH)
                .checked_sub(tail_at)
                .and_then(|from| usize::try_from(from).ok())
                .zip(usize::try_from(size_bytes).ok())
                .and_then(|(from, size_bytes)| tail.get(from..from.checked_add(size_bytes)?));
            if size_field.is_none_or(|field| !declares(field, header_size)) {
                continue;
            }
            if let Read::Block(block) = block_at(object, at)?
                && block.kind == BlockKind::End
                && block.check == HeaderCheck::Holds
                && block.is_proved_whole_within(length)
                && block.next_at == length
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn declares(size_field: &[u8], header_size: u64) -> bool {
    let mut reader = HeaderReader::of(size_field);
    reader.number() == header_size && !reader.fields_missing && reader.left() == 0
}

pub fn block_at(object: &Object<'_>, at: u64) -> Result<Read, InputError> {
    let left = object.length().saturating_sub(at);
    if left == 0 {
        return Ok(Read::EndOfFile);
    }
    if left < FIRST_READ_LENGTH {
        return Ok(Read::Refused(Refusal::EndedEarly));
    }
    let first = bytes_present(object, at, FIRST_READ_LENGTH)?;
    let extent = match BlockExtent::of(&first, at, left) {
        Ok(extent) => extent,
        Err(refusal) => return Ok(Read::Refused(refusal)),
    };
    let block = bytes_present(object, at, extent.size)?;
    let check = HeaderCheck::of(block.get(..CRC_BYTES).is_some_and(|stored| {
        stored == crc32(block.get(CRC_BYTES..).unwrap_or_default()).to_le_bytes()
    }));
    Ok(
        parsed(&block, extent).map_or(Read::Refused(Refusal::Broken), |parsed| {
            Read::Block(Block {
                kind: parsed.kind,
                data_at: at.saturating_add(extent.size),
                next_at: parsed.next_at,
                cut_short: false,
                fields: FieldsHeld::of(parsed.fields_missing, parsed.unread_fields_run_out),
                check,
            })
        }),
    )
}

pub struct CopyOfAHeader {
    pub back_from_the_copies: u64,
    pub header: ObjectWindow,
    pub next_at: u64,
}

pub fn copy_of_a_header_at(
    object: &Object<'_>,
    at: u64,
) -> Result<Option<CopyOfAHeader>, InputError> {
    let start = bytes_present(object, at, COPY_START_BYTES_READ)?;
    let mut fields = HeaderReader::of(start.get(CRC_BYTES..).unwrap_or_default());
    let size = fields.number();
    let counted_from = offset_after(at, fields.at);
    let _flags = fields.number();
    let back_from_the_copies = fields.number();
    let length = fields.number();
    let header = ObjectWindow {
        offset: offset_after(at, fields.at),
        length,
    };
    let next_at = counted_from.saturating_add(size);
    let whole = !fields.fields_missing && header.offset.checked_add(length) == Some(next_at);
    Ok(whole.then_some(CopyOfAHeader {
        back_from_the_copies,
        header,
        next_at,
    }))
}

fn offset_after(at: u64, fields_read: usize) -> u64 {
    at.saturating_add(CRC_LENGTH)
        .saturating_add(u64::try_from(fields_read).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockExtent {
    start: u64,
    header_at: usize,
    size: u64,
}

impl BlockExtent {
    fn of(first: &[u8], start: u64, left: u64) -> Result<Self, Refusal> {
        let mut size_field = HeaderReader::of(first.get(CRC_BYTES..).unwrap_or_default());
        let header_size = size_field.number();
        if size_field.fields_missing || header_size == 0 || header_size > LARGEST_HEADER {
            return Err(Refusal::Broken);
        }
        let header_at = CRC_BYTES
            .checked_add(size_field.at)
            .ok_or(Refusal::Broken)?;
        let size = u64::try_from(header_at)
            .ok()
            .and_then(|header_at| header_at.checked_add(header_size))
            .ok_or(Refusal::Broken)?;
        if size < SHORTEST_BLOCK {
            return Err(Refusal::Broken);
        }
        if size > left {
            return Err(Refusal::EndedEarly);
        }
        Ok(Self {
            start,
            header_at,
            size,
        })
    }

    fn fields_length(self, extra_size: u64) -> usize {
        self.size
            .checked_sub(extra_size)
            .and_then(|extra_at| usize::try_from(extra_at).ok())
            .map_or(0, |extra_at| extra_at.saturating_sub(self.header_at))
    }

    fn end(self) -> Option<u64> {
        self.start.checked_add(self.size)
    }
}

struct Parsed {
    kind: BlockKind,
    next_at: u64,
    fields_missing: bool,
    unread_fields_run_out: bool,
}

fn parsed(block: &[u8], extent: BlockExtent) -> Option<Parsed> {
    let mut fields = HeaderReader::of(block.get(extent.header_at..)?);
    let kind = fields.number();
    let flags = fields.number();
    let extra_size = if flags & HAS_EXTRA == 0 {
        0
    } else {
        fields.number()
    };
    if extra_size >= extent.size {
        return None;
    }
    fields.fields_end = Some(extent.fields_length(extra_size));
    let data_size = if flags & HAS_DATA == 0 {
        0
    } else {
        fields.number()
    };
    let header_end = extent.end()?;
    let next_at = header_end.checked_add(data_size)?;
    let kind = match kind {
        MAIN => {
            let archive_flags = fields.number();
            if archive_flags & VOLUME_NUMBER_PRESENT != 0 {
                fields.number();
            }
            BlockKind::Main(MainHeader {
                headers_encrypted: false,
                volume: archive_flags & VOLUME != 0,
                solid: archive_flags & SOLID_ARCHIVE != 0,
                old_style_comment: None,
            })
        }
        ENCRYPTION => BlockKind::HeadersEncrypted,
        END => BlockKind::End,
        FILE => {
            let entry = file_fields(
                &mut fields,
                block,
                extent,
                extra_size,
                header_end,
                data_size,
                flags,
            );
            fields.fields_missing |= entry.left_after_the_records.is_a_remnant_of(FILE);
            BlockKind::File(entry.header)
        }
        SERVICE => {
            let entry = file_fields(
                &mut fields,
                block,
                extent,
                extra_size,
                header_end,
                data_size,
                flags,
            );
            fields.fields_missing |= entry.left_after_the_records.is_a_remnant_of(SERVICE);
            if entry.stored_name == COMMENT_NAME {
                BlockKind::Comment(CommentData {
                    data: entry.header.data,
                    encrypted: entry.header.encrypted(),
                    check: entry.header.listed_check,
                    refused_by_its_header: entry.method > LAST_SERVICE_METHOD
                        || !matches!(entry.version, RAR5_COMPRESSION | RAR7_COMPRESSION)
                        || entry.header.data.size_passed() > LARGEST_COMMENT_READ,
                    opens_no_window: entry.header.entry == EntryKind::Directory
                        && entry.method <= LAST_SERVICE_METHOD
                        && entry.version == RAR5_COMPRESSION
                        && (data_size != 0 || entry.header.split_after),
                    obscured: Obscured::Plain,
                    characters: CommentCharacters::Utf8,
                })
            } else {
                service_block_named(entry.stored_name, data_size)
            }
        }
        _ if data_size != 0 => BlockKind::ServiceData(ServiceData::Other),
        _ => BlockKind::Other,
    };
    let unread_fields_run_out =
        !holds_every_declared_field(block.get(extent.header_at..).unwrap_or_default());
    Some(Parsed {
        kind,
        next_at,
        fields_missing: fields.fields_missing,
        unread_fields_run_out,
    })
}

fn extra_area(block: &[u8], extent: BlockExtent, extra_size: u64, fields_end: usize) -> &[u8] {
    let extra_at = extent
        .size
        .checked_sub(extra_size)
        .and_then(|at| usize::try_from(at).ok());
    let after_the_fields = extent.header_at.checked_add(fields_end);
    match (extra_at, after_the_fields) {
        (Some(extra_at), Some(after_the_fields))
            if extra_size != 0 && extra_at >= after_the_fields =>
        {
            block.get(extra_at..).unwrap_or_default()
        }
        _ => &[],
    }
}

struct FileFields<'h> {
    header: FileHeader,
    stored_name: &'h [u8],
    version: u64,
    method: u64,
    left_after_the_records: LeftAfterTheRecords,
}

fn file_fields<'h>(
    fields: &mut HeaderReader<'h>,
    block: &[u8],
    extent: BlockExtent,
    extra_size: u64,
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
    let longest_read = u64::try_from(LONGEST_NAME_FIELD).unwrap_or(u64::MAX);
    let stored_name = fields.bytes(name_length.min(longest_read));
    let records = Records::of(extra_area(block, extent, extra_size, fields.at));
    fields.fields_missing |= records.fields_overrun;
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
                content: content_of(version, method, compression),
            },
            encryption: records.encryption,
            entry,
            split_before: flags & SPLIT_BEFORE != 0,
            split_after: flags & SPLIT_AFTER != 0,
            listed_check: records
                .blake2sp
                .map(ListedCheck::Blake2sp)
                .or(crc.map(ListedCheck::Crc32)),
            comment_in_its_header: None,
        },
        stored_name,
        version,
        method,
        left_after_the_records: records.left_after_them,
    }
}

fn content_of(version: u64, method: u64, compression: u64) -> Content {
    if method == 0 {
        return Content::Stored;
    }
    match version {
        RAR5_COMPRESSION => Content::Compressed(Decoder::Rar5(rar5_compression_of(compression))),
        RAR7_COMPRESSION => Content::Refused(Decoder::Rar5(rar7_compression_of(compression))),
        _ => Content::Refused(Decoder::NothingDecoded),
    }
}

fn rar5_compression_of(compression: u64) -> Rar5Compression {
    let shift = u32::try_from((compression >> DICTIONARY_SHIFT) & DICTIONARY_BITS).unwrap_or(0);
    Rar5Compression {
        dictionary: SMALLEST_DICTIONARY.checked_shl(shift).unwrap_or(u64::MAX),
        solid: compression & SOLID != 0,
        distances: Rar5Distances::Base,
        decoded_by: FoundBy::TheReference,
    }
}

fn rar7_compression_of(compression: u64) -> Rar5Compression {
    let shift =
        u32::try_from((compression >> DICTIONARY_SHIFT) & RAR7_DICTIONARY_BITS).unwrap_or(0);
    let whole = SMALLEST_DICTIONARY.checked_shl(shift).unwrap_or(u64::MAX);
    let fraction = (compression >> DICTIONARY_FRACTION_SHIFT) & DICTIONARY_FRACTION_BITS;
    Rar5Compression {
        dictionary: whole.saturating_add((whole / DICTIONARY_FRACTIONS).saturating_mul(fraction)),
        solid: compression & SOLID != 0,
        distances: if compression & RAR5_ALGORITHM != 0 {
            Rar5Distances::Base
        } else {
            Rar5Distances::Extended
        },
        decoded_by: FoundBy::DebarAlone,
    }
}

#[derive(Default)]
struct Records {
    encryption: Encryption,
    version: Option<u64>,
    redirected: bool,
    blake2sp: Option<Blake2spDigest>,
    fields_overrun: bool,
    left_after_them: LeftAfterTheRecords,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum LeftAfterTheRecords {
    #[default]
    Nothing,
    OneByte {
        after_service_data: bool,
    },
}

impl LeftAfterTheRecords {
    const fn is_a_remnant_of(self, kind: u64) -> bool {
        match self {
            Self::Nothing => false,
            Self::OneByte { after_service_data } => !(after_service_data && kind == SERVICE),
        }
    }
}

impl Records {
    fn of(extra: &[u8]) -> Self {
        let mut found = Self::default();
        let mut records = HeaderReader::of(extra);
        let mut last_record_type = None;
        while records.left() >= SMALLEST_RECORD {
            let size = records.number();
            let left = u64::try_from(records.left()).unwrap_or(u64::MAX);
            if size == 0 || left == 0 || size > left || i64::try_from(size).is_err() {
                found.fields_overrun = true;
                break;
            }
            let Some((size, next)) = usize::try_from(size)
                .ok()
                .and_then(|size| Some((size, records.at.checked_add(size)?)))
            else {
                found.fields_overrun = true;
                break;
            };
            let mut record = records.record(size);
            let record_type = record.number();
            if record.at > size {
                found.fields_overrun = true;
                break;
            }
            match record_type {
                ENCRYPTION_RECORD => {
                    let known = record.number() == DECRYPTED_ENCRYPTION_VERSION;
                    found.encryption = found.encryption.with_a_record_of_version(known);
                }
                VERSION_RECORD => {
                    let _flags = record.number();
                    found.version = Some(record.number());
                }
                HASH_RECORD => {
                    if record.number() == BLAKE2SP {
                        let mut present = record.bytes(BLAKE2SP_BYTES).iter().copied();
                        let digest = Blake2spDigest::default().map(|_| present.next().unwrap_or(0));
                        found.blake2sp = Some(digest);
                    }
                }
                REDIRECTION_RECORD => found.redirected = true,
                _ => {}
            }
            found.fields_overrun |= record.fields_missing;
            last_record_type = Some(record_type);
            records.at = next;
        }
        if records.left() != 0 && records.left() < SMALLEST_RECORD {
            found.left_after_them = LeftAfterTheRecords::OneByte {
                after_service_data: last_record_type == Some(SERVICE_DATA_RECORD),
            };
        }
        found
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn rar_7s_algorithm_is_decoded_by_debar_alone_with_its_dictionary_fraction_and_distances() {
        let rar7 = |compression: u64| match content_of(RAR7_COMPRESSION, 1, compression) {
            Content::Refused(Decoder::Rar5(compression)) => compression,
            other => panic!("RAR 7's algorithm is refused by the reference: {other:?}"),
        };
        let one_mebibyte_and_seven_thirty_seconds = rar7((3 << 10) | (7 << 15));
        assert_eq!(
            one_mebibyte_and_seven_thirty_seconds.dictionary,
            (1 << 20) + (1 << 15) * 7
        );
        assert_eq!(
            one_mebibyte_and_seven_thirty_seconds.distances,
            Rar5Distances::Extended
        );
        assert_eq!(
            one_mebibyte_and_seven_thirty_seconds.decoded_by,
            FoundBy::DebarAlone
        );
        assert_eq!(rar7(20 << 10).dictionary, (128 * 1024) << 20);
        assert_eq!(rar7(RAR5_ALGORITHM).distances, Rar5Distances::Base);
        assert_eq!(
            content_of(RAR5_COMPRESSION, 1, 20 << 10),
            Content::Compressed(Decoder::Rar5(Rar5Compression {
                dictionary: (128 * 1024) << 4,
                solid: false,
                distances: Rar5Distances::Base,
                decoded_by: FoundBy::TheReference,
            }))
        );
        assert_eq!(
            content_of(2, 1, 0),
            Content::Refused(Decoder::NothingDecoded)
        );
    }

    fn block(header: &[u8]) -> Vec<u8> {
        let mut sized = vec![u8::try_from(header.len()).unwrap()];
        sized.extend_from_slice(header);
        let mut block = crc32(&sized).to_le_bytes().to_vec();
        block.extend(sized);
        block
    }

    fn read(bytes: Vec<u8>) -> Read {
        block_at(&Object::held(bytes, WorkMeter::unlimited()), 0).unwrap()
    }

    fn file_header(extra_size: u8, extra: &[u8]) -> Vec<u8> {
        let mut header = vec![2, 1, extra_size, 0, 0, 0, 0, 0, 1, b'a'];
        header.extend_from_slice(extra);
        header
    }

    fn encrypted(read: Read) -> bool {
        match read {
            Read::Block(Block {
                kind: BlockKind::File(file),
                ..
            }) => file.encrypted(),
            other => panic!("not a file header: {other:?}"),
        }
    }

    #[test]
    fn a_number_whose_tenth_byte_carries_bits_past_63_keeps_only_bit_63_as_the_reference_reads_it()
    {
        let mut bit_63 = vec![0x80; 9];
        bit_63.push(0x01);
        let mut past_bit_63 = vec![0x80; 9];
        past_bit_63.push(0x03);

        assert_eq!(HeaderReader::of(&bit_63).number(), 1 << 63);
        assert_eq!(HeaderReader::of(&past_bit_63).number(), 1 << 63);
    }

    #[test]
    fn a_header_whose_fields_run_out_is_read_as_the_reference_reads_it_and_named() {
        let Read::Block(read) = read(block(&[2, 0, 0x80])) else {
            panic!("refused");
        };
        assert_eq!(read.fields, FieldsHeld::NotAll);
        assert_eq!(read.check, HeaderCheck::Holds);
        let Read::Block(whole) = read_whole_main_header() else {
            panic!("refused");
        };
        assert_ne!(whole.fields, FieldsHeld::NotAll);
    }

    fn read_whole_main_header() -> Read {
        read(block(&[1, 0, 0]))
    }

    #[test]
    fn a_header_larger_than_the_largest_a_size_field_can_state_is_refused() {
        let mut too_large = vec![0; CRC_BYTES];
        too_large.extend([0x80, 0x80, 0x80, 0x01, 0, 0, 0]);
        assert_eq!(read(too_large), Read::Refused(Refusal::Broken));
    }

    #[test]
    fn a_block_shorter_than_seven_bytes_is_refused_as_broken_and_one_cut_by_the_end_as_ended_early()
    {
        assert_eq!(read(block(&[1])), Read::Refused(Refusal::EndedEarly));
        let mut declared_shorter = block(&[1]);
        declared_shorter.push(0);
        assert_eq!(read(declared_shorter), Read::Refused(Refusal::Broken));
    }

    #[test]
    fn several_whole_extra_records_parse_cleanly() {
        let encryption = [2, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let version = [3, VERSION_RECORD.try_into().unwrap(), 0, 3];
        let unknown = [2, 9, 0];
        for records in [
            [&encryption[..], &version[..]].concat(),
            [&encryption[..], &version[..], &unknown[..]].concat(),
        ] {
            let extra_size = u8::try_from(records.len()).unwrap();
            let read = read(block(&file_header(extra_size, &records)));
            let Read::Block(parsed) = read.clone() else {
                panic!("refused");
            };
            assert_ne!(parsed.fields, FieldsHeld::NotAll, "{records:?}");
            assert!(encrypted(read));
            let BlockKind::File(file) = parsed.kind else {
                panic!("not a file header");
            };
            assert_eq!(file.name, b"a;3");
        }
    }

    #[test]
    fn the_block_after_a_damaged_header_is_read() {
        let past_its_size = [1, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let damaged = block(&file_header(3, &past_its_size));
        let whole = block(&file_header(0, &[]));
        let object = Object::held([damaged.clone(), whole].concat(), WorkMeter::unlimited());
        let Read::Block(first) = block_at(&object, 0).unwrap() else {
            panic!("refused");
        };
        assert_eq!(first.fields, FieldsHeld::NotAll);
        assert_eq!(first.next_at, u64::try_from(damaged.len()).unwrap());
        let Read::Block(second) = block_at(&object, first.next_at).unwrap() else {
            panic!("refused");
        };
        assert_ne!(second.fields, FieldsHeld::NotAll);
        assert!(matches!(second.kind, BlockKind::File(_)));
    }

    #[test]
    fn a_record_whose_fields_run_past_its_size_is_named() {
        let within = [2, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let Read::Block(read_within) = read(block(&file_header(3, &within))) else {
            panic!("refused");
        };
        assert_ne!(read_within.fields, FieldsHeld::NotAll);

        let past_its_size = [1, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let Read::Block(read_past) = read(block(&file_header(3, &past_its_size))) else {
            panic!("refused");
        };
        assert_eq!(read_past.fields, FieldsHeld::NotAll);
    }

    #[test]
    fn a_record_whose_size_overruns_the_extra_area_ends_the_records_and_is_named() {
        let encryption = [2, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let type_read_past_its_size = [1, 0x81, 0];
        for malformed in [&[0, 9][..], &[9, 9][..], &type_read_past_its_size[..]] {
            let records = [malformed, &encryption[..]].concat();
            let extra_size = u8::try_from(records.len()).unwrap();
            let read = read(block(&file_header(extra_size, &records)));
            let Read::Block(parsed) = read.clone() else {
                panic!("refused");
            };
            assert_eq!(parsed.fields, FieldsHeld::NotAll, "{malformed:?}");
            assert!(!encrypted(read), "{malformed:?}");
        }
    }

    #[test]
    fn a_record_read_past_its_size_takes_the_next_records_bytes_as_the_reference_does() {
        let version_taken_from_the_next_byte = [1, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let read = read(block(&file_header(3, &version_taken_from_the_next_byte)));
        let Read::Block(parsed) = read.clone() else {
            panic!("refused");
        };
        assert_eq!(parsed.fields, FieldsHeld::NotAll);
        assert!(encrypted(read));
    }

    fn long_block(header: &[u8]) -> Vec<u8> {
        let length = u16::try_from(header.len()).unwrap();
        let mut sized = vec![
            u8::try_from(length & 0x7f).unwrap() | 0x80,
            u8::try_from(length >> 7).unwrap(),
        ];
        sized.extend_from_slice(header);
        let mut block = crc32(&sized).to_le_bytes().to_vec();
        block.extend(sized);
        block
    }

    fn named_file_header(declared_name_length: u16, name: &[u8], extra: &[u8]) -> Vec<u8> {
        let declared = [
            u8::try_from(declared_name_length & 0x7f).unwrap() | 0x80,
            u8::try_from(declared_name_length >> 7).unwrap(),
        ];
        let mut header = vec![2, 1, u8::try_from(extra.len()).unwrap(), 0, 0, 0, 0, 0];
        header.extend_from_slice(&declared);
        header.extend_from_slice(name);
        header.extend_from_slice(extra);
        header
    }

    #[test]
    fn a_name_is_read_to_at_most_8191_bytes_and_the_records_after_it_still_count() {
        let encryption = [2, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let name = vec![b'n'; LONGEST_NAME_FIELD];
        let read = read(long_block(&named_file_header(9_000, &name, &encryption)));
        let Read::Block(parsed) = read.clone() else {
            panic!("refused");
        };
        assert_ne!(parsed.fields, FieldsHeld::NotAll);
        assert!(encrypted(read));
    }

    #[test]
    fn a_name_running_into_the_extra_area_drops_the_records_and_is_named() {
        let encryption = [2, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let read = read(long_block(&named_file_header(4, b"a", &encryption)));
        let Read::Block(parsed) = read.clone() else {
            panic!("refused");
        };
        assert_eq!(parsed.fields, FieldsHeld::NotAll);
        assert!(!encrypted(read));
    }

    #[test]
    fn a_byte_left_after_the_last_record_is_named() {
        let encryption = [2, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        let records = [&encryption[..], &[7][..]].concat();
        let read = read(block(&file_header(4, &records)));
        let Read::Block(parsed) = read.clone() else {
            panic!("refused");
        };
        assert_eq!(parsed.fields, FieldsHeld::NotAll);
        assert!(encrypted(read));
    }

    #[test]
    fn an_encryption_record_of_an_unknown_version_reads_as_no_encryption_record() {
        let unknown = [2, ENCRYPTION_RECORD.try_into().unwrap(), 1];
        let Read::Block(parsed) = read(block(&file_header(3, &unknown))) else {
            panic!("refused");
        };
        let BlockKind::File(file) = parsed.kind else {
            panic!("not a file header");
        };
        assert!(!file.encrypted());
        assert_eq!(file.encryption, Encryption::Plain);
    }

    #[test]
    fn a_block_of_an_unknown_kind_holding_data_is_service_data() {
        let Read::Block(holding) = read(block(&[9, HAS_DATA.try_into().unwrap(), 4])) else {
            panic!("refused");
        };
        assert_eq!(holding.kind, BlockKind::ServiceData(ServiceData::Other));
        let Read::Block(empty) = read(block(&[9, 0])) else {
            panic!("refused");
        };
        assert_eq!(empty.kind, BlockKind::Other);
    }

    #[test]
    fn extra_records_are_read_only_after_the_header_fields() {
        let record = [2, ENCRYPTION_RECORD.try_into().unwrap(), 0];
        assert!(encrypted(read(block(&file_header(3, &record)))));
        assert!(!encrypted(read(block(&file_header(12, &record)))));
    }
}
