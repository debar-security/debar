use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::rar::content_check::ListedCheck;
use crate::rar::headers::{
    Block, BlockKind, CommentCharacters, CommentData, CommentInAHeader, Content, Decoder,
    Encryption, EntryData, EntryKind, FieldsHeld, FileHeader, HeaderCheck, MainHeader, Obscured,
    OldStyleComment, Rar4Compression, Rar4Method, Read, Refusal,
};
use crate::rar::names::rar4_name;
use crate::rar::present::bytes_present;

const MAIN_HEADER: u16 = 7;
const MAIN_SIZE_AT: usize = 4;
const MAIN_FLAGS_AT: usize = 6;
const VOLUME: u8 = 0x01;
const HAS_COMMENT: u8 = 0x02;
const SOLID_ARCHIVE: u8 = 0x08;
const PACKED_COMMENT: u8 = 0x10;
const COMMENT_LENGTH_FIELD: u64 = 2;
const PACKED_COMMENT_SIZE_FIELD: u64 = 2;

const FILE_HEADER: u16 = 21;
const FIELDS_THAT_HOLD_THE_HEADER_SIZE: usize = 12;
const PACKED_SIZE_AT: usize = 0;
const UNPACKED_SIZE_AT: usize = 4;
const CHECKSUM_AT: usize = 8;
const HEADER_SIZE_AT: usize = 10;
const ATTRIBUTES_AT: usize = 16;
const FLAGS_AT: usize = 17;
const VERSION_AT: usize = 18;
const NAME_LENGTH_AT: usize = 19;
const METHOD_AT: usize = 20;
const SPLIT_BEFORE: u8 = 0x01;
const SPLIT_AFTER: u8 = 0x02;
const ENCRYPTED: u8 = 0x04;
const FILE_COMMENT: u8 = 0x08;
const DIRECTORY_ATTRIBUTE: u8 = 0x10;
const VERSION_13: u8 = 2;
const STORED: u8 = 0;

const ADDED_FOR_EACH_BYTE: u64 = 7;
const ADDED_FOR_EACH_NUMBER_UP_TO_IT: u64 = 77;

const WINDOW: u64 = 256 * 1024;
const RAR15_COMPRESSION: Rar4Compression = Rar4Compression {
    method: Rar4Method::Rar15,
    dictionary: WINDOW,
    solid: false,
    decoded_by: FoundBy::TheReference,
};

struct Fields {
    read: Vec<u8>,
    missing: bool,
}

impl Fields {
    fn byte(&mut self, at: usize) -> u8 {
        u8::from_le_bytes(self.field(at))
    }

    fn u16_at(&mut self, at: usize) -> u16 {
        u16::from_le_bytes(self.field(at))
    }

    fn u32_at(&mut self, at: usize) -> u32 {
        u32::from_le_bytes(self.field(at))
    }

    fn field<const N: usize>(&mut self, at: usize) -> [u8; N] {
        let field = at
            .checked_add(N)
            .and_then(|end| self.read.get(at..end))
            .and_then(|field| <[u8; N]>::try_from(field).ok());
        field.unwrap_or_else(|| {
            self.missing = true;
            [0; N]
        })
    }
}

fn fields_at(object: &Object<'_>, at: u64, length: u16) -> Result<Fields, InputError> {
    Ok(Fields {
        read: bytes_present(object, at, u64::from(length))?,
        missing: false,
    })
}

pub fn block_at(object: &Object<'_>, at: u64, main_header: bool) -> Result<Read, InputError> {
    if at >= object.length() {
        return Ok(Read::EndOfFile);
    }
    if main_header {
        main_header_at(object, at)
    } else {
        file_header_at(object, at)
    }
}

fn main_header_at(object: &Object<'_>, at: u64) -> Result<Read, InputError> {
    let mut fields = fields_at(object, at, MAIN_HEADER)?;
    let size = fields.u16_at(MAIN_SIZE_AT);
    let flags = fields.byte(MAIN_FLAGS_AT);
    let after_the_fixed_fields = at.saturating_add(u64::from(MAIN_HEADER));
    let refused = size < MAIN_HEADER;
    let (main, next_at) = if refused {
        (
            MainHeader {
                headers_encrypted: false,
                volume: false,
                solid: false,
                old_style_comment: None,
            },
            after_the_fixed_fields,
        )
    } else {
        (
            MainHeader {
                headers_encrypted: false,
                volume: flags & VOLUME != 0,
                solid: flags & SOLID_ARCHIVE != 0,
                old_style_comment: comment(object, after_the_fixed_fields, flags)?,
            },
            at.saturating_add(u64::from(size)),
        )
    };
    Ok(Read::Block(Block {
        kind: BlockKind::Main(main),
        data_at: next_at,
        next_at,
        cut_short: fields.missing,
        fields: FieldsHeld::of(fields.missing || refused, false),
        check: HeaderCheck::Holds,
    }))
}

fn comment(object: &Object<'_>, at: u64, flags: u8) -> Result<Option<OldStyleComment>, InputError> {
    if flags & HAS_COMMENT == 0 {
        return Ok(None);
    }
    let mut length_field = fields_at(object, at, 2)?;
    let length = u64::from(length_field.u16_at(0));
    if length_field.missing {
        return Ok(Some(OldStyleComment::Refused));
    }
    let text_at = at.saturating_add(COMMENT_LENGTH_FIELD);
    if flags & PACKED_COMMENT == 0 {
        return Ok(
            (length != 0).then_some(OldStyleComment::Readable(CommentData {
                data: EntryData {
                    at: text_at,
                    packed_size: length,
                    declared_size: Some(length),
                    content: Content::Stored,
                },
                encrypted: false,
                check: None,
                refused_by_its_header: false,
                opens_no_window: false,
                obscured: Obscured::Plain,
                characters: CommentCharacters::Bytes,
            })),
        );
    }
    let Some(packed_size) = length.checked_sub(PACKED_COMMENT_SIZE_FIELD) else {
        return Ok(None);
    };
    let mut size_field = fields_at(object, text_at, 2)?;
    let declared = u64::from(size_field.u16_at(0));
    if size_field.missing {
        return Ok(Some(OldStyleComment::Refused));
    }
    Ok(
        (declared != 0).then_some(OldStyleComment::Readable(CommentData {
            data: EntryData {
                at: text_at.saturating_add(PACKED_COMMENT_SIZE_FIELD),
                packed_size,
                declared_size: Some(declared),
                content: Content::Compressed(Decoder::Rar4(RAR15_COMPRESSION)),
            },
            encrypted: false,
            check: None,
            refused_by_its_header: false,
            opens_no_window: false,
            obscured: Obscured::ByTheCommentKey,
            characters: CommentCharacters::Bytes,
        })),
    )
}

fn file_header_at(object: &Object<'_>, at: u64) -> Result<Read, InputError> {
    let mut fields = fields_at(object, at, FILE_HEADER)?;
    if fields.read.len() < FIELDS_THAT_HOLD_THE_HEADER_SIZE {
        return Ok(Read::Refused(Refusal::EndedEarly));
    }
    let header_size = fields.u16_at(HEADER_SIZE_AT);
    if header_size < FILE_HEADER {
        return Ok(Read::Refused(Refusal::Broken));
    }
    let packed_size = u64::from(fields.u32_at(PACKED_SIZE_AT));
    let declared_size = u64::from(fields.u32_at(UNPACKED_SIZE_AT));
    let checksum = fields.u16_at(CHECKSUM_AT);
    let attributes = fields.byte(ATTRIBUTES_AT);
    let flags = fields.byte(FLAGS_AT);
    let version = fields.byte(VERSION_AT);
    let name_length = fields.byte(NAME_LENGTH_AT);
    let method = fields.byte(METHOD_AT);
    let name_field = bytes_present(
        object,
        at.saturating_add(u64::from(FILE_HEADER)),
        u64::from(name_length),
    )?;
    let data_at = at.saturating_add(u64::from(header_size));
    let name_end = at
        .saturating_add(u64::from(FILE_HEADER))
        .saturating_add(u64::from(name_length));
    let content = match (method, version) {
        (STORED, _) => Content::Stored,
        (_, VERSION_13) => Content::Compressed(Decoder::Rar4(RAR15_COMPRESSION)),
        _ => Content::Refused(Decoder::NothingDecoded),
    };
    let file = FileHeader {
        name: rar4_name(&name_field, false),
        data: EntryData {
            at: data_at,
            packed_size,
            declared_size: Some(declared_size),
            content,
        },
        encryption: if flags & ENCRYPTED == 0 {
            Encryption::Plain
        } else {
            Encryption::Encrypted
        },
        entry: if attributes & DIRECTORY_ATTRIBUTE == 0 {
            EntryKind::File
        } else {
            EntryKind::Directory
        },
        split_before: flags & SPLIT_BEFORE != 0,
        split_after: flags & SPLIT_AFTER != 0,
        listed_check: Some(ListedCheck::Rar14Checksum(checksum)),
        comment_in_its_header: (flags & FILE_COMMENT != 0).then(|| {
            Box::new(CommentInAHeader::Unread(ObjectWindow {
                offset: name_end,
                length: data_at.saturating_sub(name_end),
            }))
        }),
    };
    Ok(Read::Block(Block {
        kind: BlockKind::File(file),
        data_at,
        next_at: data_at.saturating_add(packed_size),
        cut_short: fields.missing,
        fields: FieldsHeld::of(fields.missing, false),
        check: HeaderCheck::Holds,
    }))
}

pub fn deobscured_comment(packed: &[u8]) -> Vec<u8> {
    packed
        .iter()
        .zip(1u64..)
        .map(|(byte, number)| byte.wrapping_sub(added_to_comment_byte(number)))
        .collect()
}

fn added_to_comment_byte(number: u64) -> u8 {
    let numbers_up_to_it = number.wrapping_mul(number.wrapping_add(1)) / 2;
    let added = ADDED_FOR_EACH_BYTE
        .wrapping_mul(number)
        .wrapping_add(ADDED_FOR_EACH_NUMBER_UP_TO_IT.wrapping_mul(numbers_up_to_it));
    let [modulo_256, ..] = added.to_le_bytes();
    modulo_256
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn read(bytes: Vec<u8>, main_header: bool) -> Read {
        block_at(&Object::held(bytes, WorkMeter::unlimited()), 0, main_header).unwrap()
    }

    fn file_header(size: u16, name: &[u8]) -> Vec<u8> {
        let mut header = 5u32.to_le_bytes().to_vec();
        header.extend(9u32.to_le_bytes());
        header.extend(0x1234u16.to_le_bytes());
        header.extend(size.to_le_bytes());
        header.extend([0; 4]);
        header.extend([
            0x20,
            ENCRYPTED,
            VERSION_13,
            u8::try_from(name.len()).unwrap(),
            1,
        ]);
        header.extend(name);
        header
    }

    #[test]
    fn a_file_header_is_read_with_its_name_its_sizes_and_its_data_after_the_header_size() {
        let mut bytes = file_header(25, b"a\\b.txt");
        bytes.extend(b"data!");
        let Read::Block(block) = read(bytes, false) else {
            panic!("a block")
        };
        let BlockKind::File(file) = block.kind else {
            panic!("a file")
        };
        assert_eq!(file.name, b"a/b.txt");
        assert_eq!(file.data.at, 25);
        assert_eq!(file.data.packed_size, 5);
        assert_eq!(file.data.declared_size, Some(9));
        assert_eq!(file.listed_check, Some(ListedCheck::Rar14Checksum(0x1234)));
        assert!(file.encrypted());
        assert_eq!(
            file.data.content,
            Content::Compressed(Decoder::Rar4(RAR15_COMPRESSION))
        );
        assert_eq!(block.next_at, 30);
    }

    #[test]
    fn a_file_header_smaller_than_21_bytes_or_cut_before_its_size_ends_the_walk() {
        assert_eq!(
            read(file_header(20, b""), false),
            Read::Refused(Refusal::Broken)
        );
        assert_eq!(
            read(file_header(21, b"").get(..11).unwrap().to_vec(), false),
            Read::Refused(Refusal::EndedEarly)
        );
    }

    #[test]
    fn a_main_header_smaller_than_7_bytes_is_read_from_after_its_fixed_fields_with_no_flags() {
        let mut bytes = b"RE~^".to_vec();
        bytes.extend(5u16.to_le_bytes());
        bytes.push(SOLID_ARCHIVE | HAS_COMMENT);
        let Read::Block(block) = read(bytes, true) else {
            panic!("a block")
        };
        assert_eq!(block.next_at, 7);
        assert_eq!(block.fields, FieldsHeld::NotAll);
        let BlockKind::Main(main) = block.kind else {
            panic!("a main header")
        };
        assert!(!main.solid);
        assert_eq!(main.old_style_comment, None);
    }

    #[test]
    fn a_packed_comment_is_deobscured_with_the_comment_key() {
        assert_eq!(deobscured_comment(&[84, 245, 227, 0x7f]), [0, 0, 0, b'a']);
    }
}
