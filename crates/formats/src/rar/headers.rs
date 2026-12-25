use debar_image::FoundBy;

use crate::module::ObjectWindow;
use crate::rar::content_check::ListedCheck;

pub const UNKNOWN_SIZE_PASSED: u64 = 0x7fff_ffff_7fff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Rar14,
    Rar4,
    Rar5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    Block(Block),
    EndOfFile,
    Refused(Refusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Broken,
    EndedEarly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub kind: BlockKind,
    pub data_at: u64,
    pub next_at: u64,
    pub cut_short: bool,
    pub fields: FieldsHeld,
    pub check: HeaderCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCheck {
    Holds,
    HoldsUpToTheCommentInIt,
    Fails,
}

impl HeaderCheck {
    pub const fn of(holds: bool) -> Self {
        if holds { Self::Holds } else { Self::Fails }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldsHeld {
    All,
    AllTheReferenceReads,
    NotAll,
}

impl FieldsHeld {
    pub const fn of(fields_missing: bool, unread_fields_run_out: bool) -> Self {
        match (fields_missing, unread_fields_run_out) {
            (true, _) => Self::NotAll,
            (false, true) => Self::AllTheReferenceReads,
            (false, false) => Self::All,
        }
    }
}

impl Block {
    pub fn is_whole_within(&self, object_length: u64) -> bool {
        let size_taken_as_nothing = match &self.kind {
            BlockKind::File(file) => file.data.has_a_size_taken_as_nothing(),
            BlockKind::Comment(comment) => comment.data.has_a_size_taken_as_nothing(),
            BlockKind::Main(_)
            | BlockKind::HeadersEncrypted
            | BlockKind::End
            | BlockKind::HeaderCopies
            | BlockKind::RecoveryData(_)
            | BlockKind::Other
            | BlockKind::ServiceData(_) => false,
        };
        !self.cut_short
            && self.fields != FieldsHeld::NotAll
            && self.check != HeaderCheck::Fails
            && self.next_at <= object_length
            && !size_taken_as_nothing
    }

    pub fn is_proved_whole_within(&self, object_length: u64) -> bool {
        self.fields == FieldsHeld::All && self.is_whole_within(object_length)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockKind {
    Main(MainHeader),
    HeadersEncrypted,
    File(FileHeader),
    Comment(CommentData),
    ServiceData(ServiceData),
    HeaderCopies,
    RecoveryData(RecoveryData),
    Other,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryData {
    CountedInItsHeader { length: u64 },
    InMarkedPieces,
}

const PROTECTED_SECTOR_BYTES: u64 = 512;
const SECTOR_CHECK_BYTES: u64 = 2;

impl RecoveryData {
    pub fn of_sectors(recovery_sectors: u32, protected_sectors: u32) -> Self {
        Self::CountedInItsHeader {
            length: u64::from(recovery_sectors)
                .saturating_mul(PROTECTED_SECTOR_BYTES)
                .saturating_add(u64::from(protected_sectors).saturating_mul(SECTOR_CHECK_BYTES)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceData {
    AlternateDataStream,
    Other,
}

const STREAM_NAME: &[u8] = b"STM";
const QUICK_OPEN_NAME: &[u8] = b"QO";
pub const RECOVERY_RECORD_NAME: &[u8] = b"RR";

pub fn service_block_named(name: &[u8], data_length: u64) -> BlockKind {
    match name {
        _ if data_length == 0 => BlockKind::Other,
        QUICK_OPEN_NAME => BlockKind::HeaderCopies,
        RECOVERY_RECORD_NAME => BlockKind::RecoveryData(RecoveryData::InMarkedPieces),
        STREAM_NAME => BlockKind::ServiceData(ServiceData::AlternateDataStream),
        _ => BlockKind::ServiceData(ServiceData::Other),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainHeader {
    pub headers_encrypted: bool,
    pub volume: bool,
    pub solid: bool,
    pub old_style_comment: Option<OldStyleComment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldStyleComment {
    Readable(CommentData),
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    pub name: Vec<u8>,
    pub data: EntryData,
    pub encryption: Encryption,
    pub entry: EntryKind,
    pub split_before: bool,
    pub split_after: bool,
    pub listed_check: Option<ListedCheck>,
    pub comment_in_its_header: Option<Box<CommentInAHeader>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encryption {
    #[default]
    Plain,
    Encrypted,
}

impl Encryption {
    #[must_use]
    pub const fn with_a_record_of_version(self, version_is_known: bool) -> Self {
        match (self, version_is_known) {
            (Self::Encrypted, _) | (_, true) => Self::Encrypted,
            (Self::Plain, false) => Self::Plain,
        }
    }
}

impl FileHeader {
    pub const fn encrypted(&self) -> bool {
        matches!(self.encryption, Encryption::Encrypted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryData {
    pub at: u64,
    pub packed_size: u64,
    pub declared_size: Option<u64>,
    pub content: Content,
}

impl EntryData {
    pub const fn size_passed(&self) -> u64 {
        match self.declared_size {
            Some(size) => size,
            None => UNKNOWN_SIZE_PASSED,
        }
    }

    pub fn length_stored(&self) -> u64 {
        not_negative(self.packed_size).min(not_negative(self.size_passed()))
    }

    pub fn is_empty(&self) -> bool {
        self.packed_size == 0 && self.declared_size == Some(0)
    }

    pub fn holds_all_it_declares(&self) -> bool {
        self.declared_size
            .is_none_or(|declared| declared <= self.packed_size)
    }

    pub fn has_a_size_taken_as_nothing(&self) -> bool {
        not_negative(self.packed_size) != self.packed_size
            || not_negative(self.size_passed()) != self.size_passed()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommentData {
    pub data: EntryData,
    pub encrypted: bool,
    pub check: Option<ListedCheck>,
    pub refused_by_its_header: bool,
    pub opens_no_window: bool,
    pub obscured: Obscured,
    pub characters: CommentCharacters,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentInAHeader {
    Readable { comment: CommentData, ends_at: u64 },
    Unread(ObjectWindow),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentCharacters {
    Bytes,
    Utf8,
    Utf16LittleEndian,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Obscured {
    Plain,
    ByTheCommentKey,
}

pub const LARGEST_COMMENT_READ: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Link,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    Stored,
    Compressed(Decoder),
    Refused(Decoder),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoder {
    Rar4(Rar4Compression),
    Rar5(Rar5Compression),
    NothingDecoded,
}

impl Decoder {
    pub const fn beyond_the_reference(self) -> Self {
        match self {
            Self::Rar4(compression) => Self::Rar4(Rar4Compression {
                decoded_by: FoundBy::DebarAlone,
                ..compression
            }),
            Self::Rar5(compression) => Self::Rar5(Rar5Compression {
                decoded_by: FoundBy::DebarAlone,
                ..compression
            }),
            Self::NothingDecoded => Self::NothingDecoded,
        }
    }

    pub const fn decoded_by(self) -> FoundBy {
        match self {
            Self::Rar4(Rar4Compression { decoded_by, .. })
            | Self::Rar5(Rar5Compression { decoded_by, .. }) => decoded_by,
            Self::NothingDecoded => FoundBy::TheReference,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rar4Method {
    Rar15,
    Rar20,
    Rar29,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rar4Compression {
    pub method: Rar4Method,
    pub dictionary: u64,
    pub solid: bool,
    pub decoded_by: FoundBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rar5Compression {
    pub dictionary: u64,
    pub solid: bool,
    pub distances: Rar5Distances,
    pub decoded_by: FoundBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rar5Distances {
    Base,
    Extended,
}

fn not_negative(size: u64) -> u64 {
    if i64::try_from(size).is_ok() { size } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_size_is_passed_as_the_reference_passes_it() {
        let data = EntryData {
            at: 0,
            packed_size: 10,
            declared_size: None,
            content: Content::Stored,
        };
        assert_eq!(data.size_passed(), 9_223_372_034_707_292_159);
        assert_eq!(data.length_stored(), 10);
    }

    #[test]
    fn a_size_with_its_top_bit_set_is_taken_as_nothing_and_shown_to_be() {
        for (packed_size, declared_size) in [(u64::MAX, Some(10)), (10, Some(1 << 63))] {
            let data = EntryData {
                at: 0,
                packed_size,
                declared_size,
                content: Content::Stored,
            };
            assert_eq!(data.length_stored(), 0);
            assert!(data.has_a_size_taken_as_nothing());
        }
        let whole = EntryData {
            at: 0,
            packed_size: 10,
            declared_size: Some(10),
            content: Content::Stored,
        };
        assert!(!whole.has_a_size_taken_as_nothing());
    }
}
