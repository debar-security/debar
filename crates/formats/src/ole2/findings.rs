use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::Fields;
use crate::ole2::directory::{DirectoryEntry, EntryType};
use crate::ole2::folders::PACKAGE_STREAM;
use crate::ole2::hangul_documents::{
    DOCUMENT_INFORMATION_STREAM, HANGUL_HEADER_BYTES_READ, HANGUL_HEADER_STREAM, HangulHeader,
};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::stream_decoding::{CompressedAs, carries_the_compressed_stream_mark};
use crate::raw_deflate_stream::StopsAt;

const MACRO_STREAM_NAMES: [&str; 4] = [
    "_vba_project",
    "powerpoint document",
    "worddocument",
    PACKAGE_STREAM,
];
const VBA_PROJECT_NAME: &str = "_vba_project";
pub const LISTED_WORKBOOK_NAME: &str = "workbook";
const WORKBOOK_NAMES: [&str; 2] = [LISTED_WORKBOOK_NAME, "book"];
const BOUNDSHEET: u16 = 0x85;
const BOUNDSHEET_SHEET_TYPE_AT: u16 = 5;
const MACRO_SHEET: u8 = 1;
const DRAWING_GROUP: u16 = 0xeb;
const BIFF_HEADER_BYTES: usize = 4;
const BIFF_READ_BYTES: usize = 4096;
pub const ENCRYPTED_PACKAGE_STREAM: &str = "encryptedpackage";
const ENCRYPTION_STREAM_NAMES: [&str; 2] = ["encryptioninfo", ENCRYPTED_PACKAGE_STREAM];
const WORD_LIKE_NAMES: [&str; 2] = ["worddocument", "powerpoint document"];
const WORD_IDENTIFIER: u16 = 0xa5ec;
const WORD_FLAGS_AT: usize = 10;
const WORD_ENCRYPTED_FLAG: u16 = 0x0100;
const WORD_HEADER_BYTES: u64 = 12;
const WORKBOOK_BEGINNING: u16 = 0x0809;
const FILE_PASSWORD_RECORD: u16 = 0x2f;
const WORKBOOK_SEARCHED_BYTES: u64 = 512;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Findings {
    pub project: ProjectSigns,
    pub workbook: WorkbookSigns,
    pub hangul: Option<HangulHeader>,
    pub document_information: DocumentInformation,
    pub encrypted: bool,
    pub package: PackageSigns,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PackageSigns {
    pub is_named: bool,
    pub was_opened: bool,
    pub was_left_ciphered: bool,
}

impl PackageSigns {
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self {
            is_named: self.is_named || other.is_named,
            was_opened: self.was_opened || other.was_opened,
            was_left_ciphered: self.was_left_ciphered || other.was_left_ciphered,
        }
    }

    pub const fn note(&mut self, opened: bool) {
        self.was_opened |= opened;
        self.was_left_ciphered |= !opened;
    }

    pub const fn holds_content_left_ciphered(self) -> bool {
        self.is_named && (self.was_left_ciphered || !self.was_opened)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProjectSigns {
    pub names_a_macro_stream: bool,
    pub holds_a_vba_project: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WorkbookSigns {
    pub has_macro_sheets: bool,
    pub has_macro_sheets_left_unlisted: bool,
    pub has_drawing_group: bool,
}

impl WorkbookSigns {
    fn all_found_that_a_stream_can_add(self, stream_is_listed: bool) -> bool {
        self.has_macro_sheets
            && self.has_drawing_group
            && (stream_is_listed || self.has_macro_sheets_left_unlisted)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DocumentInformation {
    #[default]
    NotFound,
    In(StreamChain),
    InSeveralStreams,
}

impl DocumentInformation {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (found, Self::NotFound) | (Self::NotFound, found) => found,
            (found, other) if found == other => found,
            _ => Self::InSeveralStreams,
        }
    }
}

impl Findings {
    pub const fn streams_go_to_a_folder(self) -> bool {
        self.project.names_a_macro_stream || self.lists_a_workbook()
    }

    pub const fn the_reference_scans_the_streams(self) -> bool {
        self.project.names_a_macro_stream || self.workbook.has_macro_sheets
    }

    pub fn compressed_to_the_reference(
        self,
        name: Option<&str>,
        stream: &dyn ObjectBytes,
    ) -> Result<Option<CompressedAs>, InputError> {
        Ok(match self.hangul {
            Some(header) => header
                .the_reference_inflates(name)
                .then_some(CompressedAs::RawDeflate(StopsAt::TheLastByteRead)),
            None => carries_the_compressed_stream_mark(stream)?
                .then_some(CompressedAs::ZlibBehindItsSize),
        })
    }

    pub fn note_counted_stream(
        &mut self,
        sectors: &Rc<Sectors<'_>>,
        entry: &DirectoryEntry,
    ) -> Result<(), InputError> {
        let Some(name) = entry.name.as_deref() else {
            return Ok(());
        };
        self.note_a_streams_name(name);
        self.note_a_document_information(name, entry.chain);
        if self.hangul.is_none() && name == HANGUL_HEADER_STREAM && entry.chain.declared_size > 0 {
            let beginning = ChainedStream::whatever_it_declares(
                sectors,
                entry.chain,
                HANGUL_HEADER_BYTES_READ,
            )?;
            let Some(beginning) = beginning else {
                return Ok(());
            };
            self.hangul = hangul_header_in(&beginning)?;
        }
        let is_listed = name == LISTED_WORKBOOK_NAME;
        if WORKBOOK_NAMES.contains(&name)
            && !self.workbook.all_found_that_a_stream_can_add(is_listed)
        {
            let Some(stream) = ChainedStream::measured(Rc::clone(sectors), entry.chain)? else {
                return Ok(());
            };
            self.note_workbook_records(&stream, is_listed)?;
        }
        Ok(())
    }

    pub fn note_a_document_information(&mut self, name: &str, chain: StreamChain) {
        if name == DOCUMENT_INFORMATION_STREAM {
            self.document_information = self
                .document_information
                .and(DocumentInformation::In(chain));
        }
    }

    pub fn note_a_streams_name(&mut self, name: &str) {
        self.project.names_a_macro_stream |= MACRO_STREAM_NAMES.contains(&name);
        self.project.holds_a_vba_project |= name == VBA_PROJECT_NAME;
    }

    pub fn are_read_from_a_stream_named(name: &str) -> bool {
        name == HANGUL_HEADER_STREAM
            || WORKBOOK_NAMES.contains(&name)
            || WORD_LIKE_NAMES.contains(&name)
    }

    pub fn of_a_stream(name: &str, stream: &ChainedStream<'_>) -> Result<Self, InputError> {
        let mut findings = Self::default();
        findings.note_a_streams_name(name);
        if name == HANGUL_HEADER_STREAM {
            findings.hangul = hangul_header_in(stream)?;
        }
        if WORKBOOK_NAMES.contains(&name) {
            findings.note_workbook_records(stream, name == LISTED_WORKBOOK_NAME)?;
            findings.encrypted = workbook_has_a_password(stream)?;
        }
        if WORD_LIKE_NAMES.contains(&name) {
            findings.encrypted = word_document_is_encrypted(stream)?;
        }
        Ok(findings)
    }

    pub const fn lists_a_workbook(self) -> bool {
        self.workbook.has_macro_sheets || self.workbook.has_drawing_group
    }

    pub fn note_an_entrys_name(&mut self, name: &str) {
        self.package.is_named |= ENCRYPTION_STREAM_NAMES.contains(&name);
    }

    pub fn and(self, other: Self) -> Self {
        Self {
            project: ProjectSigns {
                names_a_macro_stream: self.project.names_a_macro_stream
                    || other.project.names_a_macro_stream,
                holds_a_vba_project: self.project.holds_a_vba_project
                    || other.project.holds_a_vba_project,
            },
            workbook: WorkbookSigns {
                has_macro_sheets: self.workbook.has_macro_sheets || other.workbook.has_macro_sheets,
                has_macro_sheets_left_unlisted: self.workbook.has_macro_sheets_left_unlisted
                    || other.workbook.has_macro_sheets_left_unlisted,
                has_drawing_group: self.workbook.has_drawing_group
                    || other.workbook.has_drawing_group,
            },
            hangul: self.hangul.or(other.hangul),
            document_information: self.document_information.and(other.document_information),
            encrypted: self.encrypted || other.encrypted,
            package: self.package.and(other.package),
        }
    }

    pub fn note_encryption(
        &mut self,
        sectors: &Rc<Sectors<'_>>,
        entry: &DirectoryEntry,
    ) -> Result<(), InputError> {
        let Some(name) = entry.name.as_deref() else {
            return Ok(());
        };
        if ENCRYPTION_STREAM_NAMES.contains(&name) {
            self.package.is_named = true;
            return Ok(());
        }
        if entry.entry_type != EntryType::Stream {
            return Ok(());
        }
        if WORD_LIKE_NAMES.contains(&name) {
            let Some(stream) = ChainedStream::measured(Rc::clone(sectors), entry.chain)? else {
                return Ok(());
            };
            self.encrypted |= word_document_is_encrypted(&stream)?;
        } else if WORKBOOK_NAMES.contains(&name) {
            let Some(stream) = ChainedStream::measured(Rc::clone(sectors), entry.chain)? else {
                return Ok(());
            };
            if workbook_has_a_password(&stream)? {
                self.encrypted = true;
            }
        }
        Ok(())
    }

    fn note_workbook_records(
        &mut self,
        stream: &ChainedStream<'_>,
        is_listed: bool,
    ) -> Result<(), InputError> {
        let mut records = RecordReader::default();
        let mut chunk = vec![0u8; BIFF_READ_BYTES];
        let mut offset = 0u64;
        while offset < stream.length() {
            let length = stream.length().saturating_sub(offset).min(chunk.length());
            let Some(part) = chunk.get_mut(..usize::try_from(length).unwrap_or(0)) else {
                break;
            };
            stream.read_at(offset, part)?;
            for byte in part.iter() {
                if let Some((opcode, at, value)) = records.feed(*byte) {
                    if opcode == BOUNDSHEET
                        && at == BOUNDSHEET_SHEET_TYPE_AT
                        && value == MACRO_SHEET
                    {
                        self.workbook.has_macro_sheets = true;
                        self.workbook.has_macro_sheets_left_unlisted |= !is_listed;
                    }
                    if opcode == DRAWING_GROUP {
                        self.workbook.has_drawing_group = true;
                    }
                }
            }
            offset = offset.saturating_add(length);
        }
        Ok(())
    }
}

#[derive(Default)]
struct RecordReader {
    header: [u8; BIFF_HEADER_BYTES],
    header_filled: usize,
    opcode: u16,
    data_left: u16,
    data_at: u16,
}

impl RecordReader {
    fn feed(&mut self, byte: u8) -> Option<(u16, u16, u8)> {
        if self.data_left > 0 {
            let at = self.data_at;
            self.data_at = self.data_at.saturating_add(1);
            self.data_left = self.data_left.saturating_sub(1);
            return Some((self.opcode, at, byte));
        }
        if let Some(slot) = self.header.get_mut(self.header_filled) {
            *slot = byte;
        }
        self.header_filled = self.header_filled.saturating_add(1);
        if self.header_filled == BIFF_HEADER_BYTES {
            let fields = Fields::of(&self.header);
            self.opcode = fields.u16_at(0);
            self.data_left = fields.u16_at(2);
            self.data_at = 0;
            self.header_filled = 0;
        }
        None
    }
}

fn hangul_header_in(stream: &ChainedStream<'_>) -> Result<Option<HangulHeader>, InputError> {
    let there = stream.length().min(HANGUL_HEADER_BYTES_READ);
    Ok(first_bytes(stream, there)?.and_then(|beginning| HangulHeader::read_from(&beginning)))
}

fn first_bytes(stream: &ChainedStream<'_>, wanted: u64) -> Result<Option<Vec<u8>>, InputError> {
    if stream.length() < wanted {
        return Ok(None);
    }
    let mut bytes = vec![0u8; usize::try_from(wanted).unwrap_or(0)];
    stream.read_at(0, &mut bytes)?;
    Ok(Some(bytes))
}

fn word_document_is_encrypted(stream: &ChainedStream<'_>) -> Result<bool, InputError> {
    Ok(
        first_bytes(stream, WORD_HEADER_BYTES)?.is_some_and(|header| {
            let fields = Fields::of(&header);
            fields.u16_at(0) == WORD_IDENTIFIER
                && fields.u16_at(WORD_FLAGS_AT) & WORD_ENCRYPTED_FLAG != 0
        }),
    )
}

fn workbook_has_a_password(stream: &ChainedStream<'_>) -> Result<bool, InputError> {
    let searched = stream.length().min(WORKBOOK_SEARCHED_BYTES);
    let Some(bytes) = first_bytes(stream, searched)? else {
        return Ok(false);
    };
    let fields = Fields::of(&bytes);
    if fields.u16_at(0) != WORKBOOK_BEGINNING {
        return Ok(false);
    }
    let mut at = 0usize;
    while at.saturating_add(BIFF_HEADER_BYTES) <= bytes.len() {
        let opcode = fields.u16_at(at);
        if opcode == FILE_PASSWORD_RECORD {
            return Ok(true);
        }
        let length = usize::from(fields.u16_at(at.saturating_add(2)));
        at = at.saturating_add(BIFF_HEADER_BYTES).saturating_add(length);
    }
    Ok(false)
}
