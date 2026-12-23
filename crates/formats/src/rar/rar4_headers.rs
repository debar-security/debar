use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::rar::content_check::ListedCheck;
use crate::rar::headers::{
    Block, BlockKind, CommentCharacters, CommentData, CommentInAHeader, Content, Decoder,
    Encryption, EntryData, EntryKind, FieldsHeld, FileHeader, HeaderCheck, LARGEST_COMMENT_READ,
    MainHeader, Obscured, OldStyleComment, RECOVERY_RECORD_NAME, Rar4Compression, Rar4Method, Read,
    RecoveryData, Refusal, ServiceData, service_block_named,
};
use crate::rar::names::rar4_name;
use crate::rar::present::bytes_present;

const BASE_HEADER: u16 = 7;
const MAIN_FIXED_HEADER: u16 = 13;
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
const KNOWN_KINDS: std::ops::RangeInclusive<u8> = 0x72..=END;

const END_DATA_CRC: u16 = 4;
const END_VOLUME_NUMBER: u16 = 2;
const END_RESERVED_SPACE: u16 = 7;
pub const END_HEADER_WITH_EVERY_FIELD: u16 =
    BASE_HEADER + END_DATA_CRC + END_VOLUME_NUMBER + END_RESERVED_SPACE;

const ADDED_SIZE_FOLLOWS: u16 = 0x8000;

const VOLUME: u16 = 0x0001;
const HAS_OLD_COMMENT: u16 = 0x0002;
const SOLID_ARCHIVE: u16 = 0x0008;
const HEADERS_ENCRYPTED: u16 = 0x0080;

const SPLIT_BEFORE: u16 = 0x0001;
const SPLIT_AFTER: u16 = 0x0002;
const ENCRYPTED: u16 = 0x0004;
const FILE_COMMENT: u16 = 0x0008;
const SALT: u16 = 0x0400;
const SALT_BYTES: usize = 8;
const MORE_TIMES: u16 = 0x1000;
const MORE_TIMES_FIELD: usize = 2;
const TIME_PRESENT: u16 = 8;
const DOS_TIME_BYTES: usize = 4;
const DIRECTORY_WINDOW: u16 = 0x00e0;
const WINDOW_SHIFT: u16 = 5;
const SOLID: u16 = 0x0010;
const SMALLEST_DICTIONARY: u64 = 0x1_0000;
const OLD_STYLE_COMMENT_COMPRESSION: Rar4Compression = Rar4Compression {
    method: Rar4Method::Rar29,
    dictionary: SMALLEST_DICTIONARY,
    solid: false,
    decoded_by: FoundBy::TheReference,
};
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
const LAST_DECODED_VERSION: u8 = 40;
const UNKNOWN_SIZE_PART: u32 = 0xffff_ffff;
const SERVICE_METHODS: std::ops::RangeInclusive<u8> = STORED..=BEST_METHOD;

const COMMENT_NAME: &[u8] = b"CMT";
const COMMENT_IN_UTF_16: u32 = 1;
const OLD_STREAM_SUBTYPE: u16 = 0x0105;
const OLD_SUBTYPE_AT: usize = 11;
const OLD_RECOVERY_SECTORS_AT: usize = 12;
const RECOVERY_MARK: &[u8] = b"Protect+";

struct Header {
    read: Vec<u8>,
    length_read: usize,
    fields_missing: std::cell::Cell<bool>,
}

impl Header {
    fn field<const N: usize>(&self, at: usize) -> [u8; N] {
        let field = at
            .checked_add(N)
            .and_then(|end| self.read.get(at..end))
            .and_then(|field| <[u8; N]>::try_from(field).ok());
        field.unwrap_or_else(|| {
            self.fields_missing.set(true);
            [0; N]
        })
    }

    fn byte(&self, at: usize) -> u8 {
        u8::from_le_bytes(self.field(at))
    }

    fn u16_at(&self, at: usize) -> u16 {
        u16::from_le_bytes(self.field(at))
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.field(at))
    }

    fn bytes(&self, at: usize, length: usize) -> &[u8] {
        let end = at.saturating_add(length).min(self.read.len());
        let bytes = self.read.get(at..end).unwrap_or_default();
        if bytes.len() < length {
            self.fields_missing.set(true);
        }
        bytes
    }

    fn crc_holds(&self) -> bool {
        self.crc_holds_over(self.read.len())
    }

    fn crc_holds_over(&self, length: usize) -> bool {
        let read = self
            .read
            .get(2..length.min(self.read.len()))
            .unwrap_or_default();
        let stored = self.read.get(..2).map_or(0, |crc| {
            u16::from_le_bytes(<[u8; 2]>::try_from(crc).unwrap_or_default())
        });
        low_crc16(read) == stored
    }

    fn cut_short(&self) -> bool {
        self.read.len() < self.length_read
    }
}

pub fn block_at(object: &Object<'_>, at: u64) -> Result<Read, InputError> {
    if at >= object.length() {
        return Ok(Read::EndOfFile);
    }
    let base = header_read(object, at, BASE_HEADER)?;
    let header_size = base.u16_at(5);
    if header_size < BASE_HEADER {
        return Ok(Read::Refused(Refusal::Broken));
    }
    let kind = base.byte(2);
    let flags = base.u16_at(3);
    let header = header_read(object, at, length_read(kind, flags, header_size))?;
    if kind == MAIN && header_size < MAIN_FIXED_HEADER {
        header.fields_missing.set(true);
    }
    let Some(header_end) = at.checked_add(u64::from(header_size)) else {
        return Ok(Read::Refused(Refusal::Broken));
    };
    let added = match kind {
        FILE | SERVICE => packed_size(&header, flags),
        PROTECT | OLD_SERVICE => u64::from(header.u32_at(7)),
        MAIN | OLD_COMMENT | END => 0,
        _ if flags & ADDED_SIZE_FOLLOWS != 0 => u64::from(header.u32_at(7)),
        _ => 0,
    };
    let Some(next_at) = header_end
        .checked_add(added)
        .filter(|next_at| *next_at > at)
    else {
        return Ok(Read::Refused(Refusal::Broken));
    };
    let check = if kind == FILE && flags & FILE_COMMENT != 0 {
        check_of_a_header_holding_a_comment(&header, length_before_a_comment(&header, flags))
    } else {
        HeaderCheck::of(header.crc_holds())
    };
    let kind = match kind {
        MAIN => BlockKind::Main(main_header(object, at, flags)?),
        END => BlockKind::End,
        FILE => BlockKind::File(FileHeader {
            comment_in_its_header: comment_in_a_file_header(object, &header, flags, at)?,
            ..file_header(&header, flags, header_end)
        }),
        SERVICE => service_block(&header, flags, header_end),
        OLD_SERVICE => old_service_block(&header, added),
        PROTECT => old_recovery_block(&header),
        OLD_COMMENT if header_size > OLD_COMMENT_HEADER => {
            BlockKind::ServiceData(ServiceData::Other)
        }
        _ if !KNOWN_KINDS.contains(&kind) && added != 0 => {
            BlockKind::ServiceData(ServiceData::Other)
        }
        _ => BlockKind::Other,
    };
    Ok(Read::Block(Block {
        kind,
        data_at: header_end,
        next_at,
        cut_short: header.cut_short(),
        fields: FieldsHeld::of(header.fields_missing.get(), false),
        check,
    }))
}

pub fn ends_with_an_end_block(object: &Object<'_>) -> Result<bool, InputError> {
    let length = object.length();
    let tail_at = length.saturating_sub(u64::from(END_HEADER_WITH_EVERY_FIELD));
    let tail = bytes_present(object, tail_at, u64::from(END_HEADER_WITH_EVERY_FIELD))?;
    for header_size in BASE_HEADER..=END_HEADER_WITH_EVERY_FIELD {
        let Some(at) = length.checked_sub(u64::from(header_size)) else {
            return Ok(false);
        };
        let declares_an_end_block_of_that_size = at
            .checked_sub(tail_at)
            .and_then(|from| usize::try_from(from).ok())
            .and_then(|from| tail.get(from..))
            .is_some_and(|header| {
                header.get(2) == Some(&END)
                    && header.get(5..7) == Some(header_size.to_le_bytes().as_slice())
            });
        if !declares_an_end_block_of_that_size {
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
    Ok(false)
}

fn check_of_a_header_holding_a_comment(header: &Header, before_it: usize) -> HeaderCheck {
    match (header.crc_holds_over(before_it), header.crc_holds()) {
        (true, true) => HeaderCheck::Holds,
        (true, false) => HeaderCheck::HoldsUpToTheCommentInIt,
        (false, _) => HeaderCheck::Fails,
    }
}

const fn length_read(kind: u8, flags: u16, header_size: u16) -> u16 {
    match kind {
        OLD_COMMENT => OLD_COMMENT_HEADER,
        MAIN if flags & HAS_OLD_COMMENT != 0 => MAIN_FIXED_HEADER,
        _ => header_size,
    }
}

fn header_read(object: &Object<'_>, at: u64, length: u16) -> Result<Header, InputError> {
    Ok(Header {
        read: bytes_present(object, at, u64::from(length))?,
        length_read: usize::from(length),
        fields_missing: std::cell::Cell::new(false),
    })
}

fn packed_size(header: &Header, flags: u16) -> u64 {
    let low = u64::from(header.u32_at(7));
    if flags & LARGE == 0 {
        return low;
    }
    u64::from(header.u32_at(FILE_FIELDS)) << 32 | low
}

fn main_header(object: &Object<'_>, at: u64, flags: u16) -> Result<MainHeader, InputError> {
    let old_style_comment = if flags & HAS_OLD_COMMENT == 0 {
        None
    } else {
        Some(old_style_comment(
            object,
            at.saturating_add(u64::from(MAIN_FIXED_HEADER)),
        )?)
    };
    Ok(MainHeader {
        headers_encrypted: flags & HEADERS_ENCRYPTED != 0,
        volume: flags & VOLUME != 0,
        solid: flags & SOLID_ARCHIVE != 0,
        old_style_comment,
    })
}

fn old_style_comment(object: &Object<'_>, at: u64) -> Result<OldStyleComment, InputError> {
    let header = header_read(object, at, OLD_COMMENT_HEADER)?;
    let size = header.u16_at(5);
    if header.byte(2) != OLD_COMMENT || size < OLD_COMMENT_HEADER || !header.crc_holds() {
        return Ok(OldStyleComment::Refused);
    }
    let version = header.byte(9);
    let method = header.byte(10);
    let content = if method == STORED {
        Content::Stored
    } else if (15..=LAST_VERSION).contains(&version) && method <= BEST_METHOD {
        Content::Compressed(decoder_of(version, OLD_STYLE_COMMENT_COMPRESSION))
    } else if version <= LAST_DECODED_VERSION && method <= BEST_METHOD {
        Content::Refused(decoder_of(version, OLD_STYLE_COMMENT_COMPRESSION).beyond_the_reference())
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
                u64::from(header.u16_at(7))
            }),
            content,
        },
        encrypted: false,
        check: Some(ListedCheck::LowCrc16(header.u16_at(11))),
        refused_by_its_header: false,
        opens_no_window: false,
        obscured: Obscured::Plain,
        characters: CommentCharacters::Bytes,
    }))
}

struct FileFields {
    data: EntryData,
    name_field: Vec<u8>,
    after_the_name: usize,
    encrypted: bool,
    version: u8,
    host: u8,
    attributes: u32,
    method: u8,
    crc: u32,
}

fn file_fields(header: &Header, flags: u16, data_at: u64) -> FileFields {
    let unpacked_low = header.u32_at(11);
    let (unpacked_size, name_at) = if flags & LARGE == 0 {
        (
            (unpacked_low != UNKNOWN_SIZE_PART).then_some(u64::from(unpacked_low)),
            FILE_FIELDS,
        )
    } else {
        let unpacked_high = header.u32_at(FILE_FIELDS.saturating_add(4));
        let unknown = unpacked_low == UNKNOWN_SIZE_PART && unpacked_high == UNKNOWN_SIZE_PART;
        (
            (!unknown).then_some(u64::from(unpacked_high) << 32 | u64::from(unpacked_low)),
            FILE_FIELDS.saturating_add(LARGE_SIZE_FIELDS),
        )
    };
    let name_length = usize::from(header.u16_at(26));
    let version = header.byte(24);
    let method = header.byte(25);
    FileFields {
        data: EntryData {
            at: data_at,
            packed_size: packed_size(header, flags),
            declared_size: unpacked_size,
            content: content_of(version, method, compression_of(flags)),
        },
        name_field: header.bytes(name_at, name_length).to_vec(),
        after_the_name: name_at.saturating_add(name_length),
        encrypted: flags & ENCRYPTED != 0,
        version,
        host: header.byte(15),
        method,
        crc: header.u32_at(16),
        attributes: header.u32_at(28),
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
        encryption: if fields.encrypted {
            Encryption::Encrypted
        } else {
            Encryption::Plain
        },
        entry,
        split_before: flags & SPLIT_BEFORE != 0,
        split_after: flags & SPLIT_AFTER != 0,
        listed_check: Some(ListedCheck::Crc32(fields.crc)),
        comment_in_its_header: None,
    }
}

fn length_before_a_comment(header: &Header, flags: u16) -> usize {
    let fields = Header {
        read: header.read.clone(),
        length_read: header.length_read,
        fields_missing: std::cell::Cell::new(false),
    };
    let mut length = file_fields(&fields, flags, 0).after_the_name;
    if flags & SALT != 0 {
        length = length.saturating_add(SALT_BYTES);
    }
    if flags & MORE_TIMES != 0 {
        length = length.saturating_add(more_times_length(fields.u16_at(length)));
    }
    length.min(header.read.len())
}

fn more_times_length(modes: u16) -> usize {
    let times = [12, 8, 4].into_iter().enumerate().map(|(number, shift)| {
        let mode = modes >> shift;
        let precision = usize::from(mode & 3);
        match (mode & TIME_PRESENT != 0, number) {
            (false, _) => 0,
            (true, 0) => precision,
            (true, _) => precision.saturating_add(DOS_TIME_BYTES),
        }
    });
    times.fold(MORE_TIMES_FIELD, usize::saturating_add)
}

fn comment_in_a_file_header(
    object: &Object<'_>,
    header: &Header,
    flags: u16,
    header_at: u64,
) -> Result<Option<Box<CommentInAHeader>>, InputError> {
    if flags & FILE_COMMENT == 0 {
        return Ok(None);
    }
    let after = |length: usize| header_at.saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
    let ends_at = after(header.length_read);
    let starts_at = after(length_before_a_comment(header, flags));
    let found = match old_style_comment(object, starts_at)? {
        OldStyleComment::Readable(comment)
            if comment.data.at.saturating_add(comment.data.packed_size) <= ends_at =>
        {
            CommentInAHeader::Readable { comment, ends_at }
        }
        OldStyleComment::Readable(_) | OldStyleComment::Refused => {
            CommentInAHeader::Unread(ObjectWindow {
                offset: starts_at,
                length: ends_at.saturating_sub(starts_at),
            })
        }
    };
    Ok(Some(Box::new(found)))
}

fn service_block(header: &Header, flags: u16, data_at: u64) -> BlockKind {
    let fields = file_fields(header, flags, data_at);
    let name_end = fields
        .name_field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(fields.name_field.len());
    let name = fields.name_field.get(..name_end).unwrap_or_default();
    if name == RECOVERY_RECORD_NAME && fields.data.packed_size != 0 {
        return recovery_block(header, fields.after_the_name);
    }
    if name != COMMENT_NAME {
        return service_block_named(name, fields.data.packed_size);
    }
    BlockKind::Comment(CommentData {
        data: fields.data,
        encrypted: fields.encrypted,
        check: Some(ListedCheck::Crc32(fields.crc)),
        refused_by_its_header: !SERVICE_METHODS.contains(&fields.method)
            || fields.version > LAST_DECODED_VERSION
            || fields.data.size_passed() > LARGEST_COMMENT_READ,
        opens_no_window: false,
        obscured: Obscured::Plain,
        characters: if fields.attributes & COMMENT_IN_UTF_16 == 0 {
            CommentCharacters::Bytes
        } else {
            CommentCharacters::Utf16LittleEndian
        },
    })
}

fn recovery_block(header: &Header, after_the_name: usize) -> BlockKind {
    let counts = header
        .read
        .get(after_the_name..)
        .and_then(|record| record.strip_prefix(RECOVERY_MARK))
        .and_then(|counts| counts.split_first_chunk::<4>())
        .and_then(|(recovery, rest)| Some((*recovery, *rest.first_chunk::<4>()?)));
    counts.map_or(BlockKind::Other, |(recovery, protected)| {
        BlockKind::RecoveryData(RecoveryData::of_sectors(
            u32::from_le_bytes(recovery),
            u32::from_le_bytes(protected),
        ))
    })
}

fn old_recovery_block(header: &Header) -> BlockKind {
    let counts = header
        .read
        .get(OLD_RECOVERY_SECTORS_AT..)
        .and_then(|counts| counts.split_first_chunk::<2>())
        .and_then(|(recovery, rest)| Some((*recovery, *rest.first_chunk::<4>()?)));
    counts.map_or(BlockKind::Other, |(recovery, protected)| {
        BlockKind::RecoveryData(RecoveryData::of_sectors(
            u32::from(u16::from_le_bytes(recovery)),
            u32::from_le_bytes(protected),
        ))
    })
}

fn old_service_block(header: &Header, data_length: u64) -> BlockKind {
    match header.u16_at(OLD_SUBTYPE_AT) {
        _ if data_length == 0 => BlockKind::Other,
        OLD_STREAM_SUBTYPE => BlockKind::ServiceData(ServiceData::AlternateDataStream),
        _ => BlockKind::ServiceData(ServiceData::Other),
    }
}

const fn compression_of(flags: u16) -> Rar4Compression {
    Rar4Compression {
        method: Rar4Method::Rar29,
        dictionary: SMALLEST_DICTIONARY << ((flags & DIRECTORY_WINDOW) >> WINDOW_SHIFT),
        solid: flags & SOLID != 0,
        decoded_by: FoundBy::TheReference,
    }
}

const fn decoder_of(version: u8, compression: Rar4Compression) -> Decoder {
    let (method, decoded_by) = match version {
        13..=15 => (Rar4Method::Rar15, FoundBy::TheReference),
        20 | 26 => (Rar4Method::Rar20, FoundBy::TheReference),
        29 => (Rar4Method::Rar29, FoundBy::TheReference),
        0..=12 | 16..=19 => (Rar4Method::Rar15, FoundBy::DebarAlone),
        21..=25 | 27 | 28 => (Rar4Method::Rar20, FoundBy::DebarAlone),
        30..=LAST_DECODED_VERSION => (Rar4Method::Rar29, FoundBy::DebarAlone),
        _ => return Decoder::NothingDecoded,
    };
    Decoder::Rar4(Rar4Compression {
        method,
        decoded_by,
        ..compression
    })
}

const fn content_of(version: u8, method: u8, compression: Rar4Compression) -> Content {
    if method == STORED {
        Content::Stored
    } else if 13 <= version && version <= LAST_VERSION {
        Content::Compressed(decoder_of(version, compression))
    } else {
        Content::Refused(decoder_of(version, compression))
    }
}

fn low_crc16(bytes: &[u8]) -> u16 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    u16::try_from(crc.sum() & 0xffff).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn a_version_the_reference_does_not_decode_is_decoded_by_debar_alone_as_its_neighbours_are() {
        let decoded = |version: u8| match content_of(version, 0x33, compression_of(0)) {
            Content::Compressed(Decoder::Rar4(compression))
            | Content::Refused(Decoder::Rar4(compression)) => {
                Some((compression.method, compression.decoded_by))
            }
            Content::Stored | Content::Compressed(_) | Content::Refused(_) => None,
        };
        for (versions, method, decoded_by) in [
            (
                &[13u8, 14, 15][..],
                Rar4Method::Rar15,
                FoundBy::TheReference,
            ),
            (&[20, 26], Rar4Method::Rar20, FoundBy::TheReference),
            (&[29], Rar4Method::Rar29, FoundBy::TheReference),
            (&[0, 12, 16, 19], Rar4Method::Rar15, FoundBy::DebarAlone),
            (&[21, 25, 27, 28], Rar4Method::Rar20, FoundBy::DebarAlone),
            (&[30, 36, 40], Rar4Method::Rar29, FoundBy::DebarAlone),
        ] {
            for version in versions {
                assert_eq!(
                    decoded(*version),
                    Some((method, decoded_by)),
                    "version {version}"
                );
            }
        }
        assert_eq!(decoded(41), None);
        assert_eq!(
            content_of(12, 0x33, compression_of(0)),
            Content::Refused(Decoder::Rar4(Rar4Compression {
                method: Rar4Method::Rar15,
                decoded_by: FoundBy::DebarAlone,
                ..compression_of(0)
            }))
        );
    }

    fn rar4_block(kind: u8, fields: &[u8]) -> Vec<u8> {
        let mut header = vec![kind, 0, 0];
        header.extend(
            u16::try_from(fields.len().checked_add(7).unwrap())
                .unwrap()
                .to_le_bytes(),
        );
        header.extend_from_slice(fields);
        let mut block = low_crc16(&header).to_le_bytes().to_vec();
        block.extend(header);
        block
    }

    fn read(bytes: Vec<u8>) -> Block {
        match block_at(&Object::held(bytes, WorkMeter::unlimited()), 0).unwrap() {
            Read::Block(block) => block,
            other => panic!("not a block: {other:?}"),
        }
    }

    fn old_service_block_of(subtype: u16, data: &[u8]) -> BlockKind {
        let mut fields = u32::try_from(data.len()).unwrap().to_le_bytes().to_vec();
        fields.extend(subtype.to_le_bytes());
        fields.push(0);
        let mut bytes = rar4_block(OLD_SERVICE, &fields);
        bytes.extend_from_slice(data);
        read(bytes).kind
    }

    #[test]
    fn an_old_service_block_holding_a_stream_or_other_data_is_named_by_what_it_holds() {
        assert_eq!(
            old_service_block_of(OLD_STREAM_SUBTYPE, b"stream bytes"),
            BlockKind::ServiceData(ServiceData::AlternateDataStream)
        );
        assert_eq!(
            old_service_block_of(0x0100, b"extended attributes"),
            BlockKind::ServiceData(ServiceData::Other)
        );
        assert_eq!(
            old_service_block_of(OLD_STREAM_SUBTYPE, b""),
            BlockKind::Other
        );
    }

    #[test]
    fn an_old_style_comment_block_outside_the_main_header_is_service_data() {
        let mut fields = 5u16.to_le_bytes().to_vec();
        fields.extend([20, STORED, 0, 0]);
        fields.extend(b"notes");
        assert_eq!(
            read(rar4_block(OLD_COMMENT, &fields)).kind,
            BlockKind::ServiceData(ServiceData::Other)
        );
        assert_eq!(
            read(rar4_block(OLD_COMMENT, fields.get(..6).unwrap())).kind,
            BlockKind::Other
        );
    }

    fn comment_refused_by_its_header(method_byte: u8) -> bool {
        let mut fields = 5u32.to_le_bytes().to_vec();
        fields.extend(5u32.to_le_bytes());
        fields.extend([0; 9]);
        fields.extend([LAST_VERSION, method_byte]);
        fields.extend(u16::try_from(COMMENT_NAME.len()).unwrap().to_le_bytes());
        fields.extend([0; 4]);
        fields.extend(COMMENT_NAME);
        match read(rar4_block(SERVICE, &fields)).kind {
            BlockKind::Comment(comment) => comment.refused_by_its_header,
            other => panic!("not a comment: {other:?}"),
        }
    }

    #[test]
    fn a_comment_method_byte_is_read_as_a_byte_wrapping_below_stored() {
        for accepted in STORED..=BEST_METHOD {
            assert!(!comment_refused_by_its_header(accepted), "{accepted:#x}");
        }
        for refused in [0x00, STORED - 1, BEST_METHOD + 1, 0xff] {
            assert!(comment_refused_by_its_header(refused), "{refused:#x}");
        }
    }

    #[test]
    fn a_file_header_too_short_for_its_fields_is_read_and_named() {
        let short = read(rar4_block(FILE, &[]));
        assert_eq!(short.fields, FieldsHeld::NotAll);
        assert_eq!(short.check, HeaderCheck::Holds);
        assert_eq!(short.next_at, 7);
    }

    #[test]
    fn a_header_whose_checksum_fails_is_read_all_the_same() {
        let mut damaged = rar4_block(END, &[]);
        damaged[0] ^= 0xff;
        let read = read(damaged);
        assert_eq!(read.check, HeaderCheck::Fails);
        assert_eq!(read.fields, FieldsHeld::All);
    }

    #[test]
    fn a_main_header_with_an_old_style_comment_is_checked_over_its_fixed_fields() {
        let mut fixed = vec![MAIN];
        fixed.extend(HAS_OLD_COMMENT.to_le_bytes());
        fixed.extend(40u16.to_le_bytes());
        fixed.extend([0; 6]);
        let mut block = low_crc16(&fixed).to_le_bytes().to_vec();
        block.extend(fixed);
        block.extend([0x55; 27]);
        assert_eq!(read(block).check, HeaderCheck::Holds);
    }
}
