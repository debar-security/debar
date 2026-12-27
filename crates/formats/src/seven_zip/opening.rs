use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::pulled::{Pull, Reading};
use crate::seven_zip::archive_header::{
    ArchiveHeader, FirstProperty, archive_header, first_property, streams_info,
};
use crate::seven_zip::coder_bytes::CoderHistory;
use crate::seven_zip::folder::Decoding;
use crate::seven_zip::folder_bytes::{Ending, FolderBytes, FolderSource, packs_from};
use crate::seven_zip::header_meter::HeaderMeter;
use crate::seven_zip::header_reader::{BesideTheList, HeaderReader, Unread};
use crate::seven_zip::packed_read::PackedRead;
use crate::seven_zip::walk::Walk;

pub const SIGNATURE: &[u8] = b"7z\xbc\xaf\x27\x1c";
pub const START_HEADER_BYTES: u64 = 32;
pub const LARGEST_ALLOCATION: u64 = 1 << 30;
const MAJOR_VERSION: u8 = 0;
const START_HEADER_CHECK_AT: usize = 8;
const START_HEADER_CHECKED_FROM: usize = 12;
const HEADER_CHECKED_AT_ONCE: u64 = 64 * 1024;
const RECOVERY_SEARCH_BYTES: u64 = 500;
pub const HELD_PER_HEADER_BYTE: u64 = 16;
const HEAP_HELD_PER_HEADER_BYTE_ACCOUNTED: u64 = 4;
const DECODED_HEADER_GROWTH: u64 = 2;
const HEADER_MARKS: [[u8; 2]; 2] = [[0x17, 0x06], [0x01, 0x04]];

pub enum Opened {
    Archive(Box<Archive>),
    Empty,
    NothingWhereItSaysMore,
    NoNextHeader,
    Damaged { at: u64 },
    Encrypted,
    HeaderBeyondTheDecoderLimit,
    HeaderBeyondTheLargestAllocation { at: u64 },
}

pub struct Archive {
    pub header: ArchiveHeader,
    pub data_start: u64,
    pub header_ended_short: bool,
    pub packs_reach_past_the_header: bool,
    pub header_unpacked_from: Option<PackedRead>,
    pub beside_the_list: BesideTheList,
    _header_charged: HistoryCharged,
}

pub struct NextHeader {
    offset: u64,
    length: u64,
    check: u32,
}

impl NextHeader {
    pub fn within(&self, archive: &Object<'_>) -> Option<ObjectWindow> {
        let offset = START_HEADER_BYTES.checked_add(self.offset)?;
        offset
            .checked_add(self.length)
            .is_some_and(|end| end <= archive.length())
            .then_some(ObjectWindow {
                offset,
                length: self.length,
            })
    }

    pub fn check_holds_over(
        &self,
        archive: &Object<'_>,
        header: ObjectWindow,
    ) -> Result<bool, InputError> {
        let mut crc = Crc::new();
        let mut piece = Vec::new();
        let mut at = header.offset;
        while at < header.end() {
            let length = header.end().saturating_sub(at).min(HEADER_CHECKED_AT_ONCE);
            piece.resize(usize::try_from(length).unwrap_or(0), 0);
            archive.read_at(at, &mut piece)?;
            archive.charge_decoded(piece.len())?;
            crc.update(&piece);
            at = at.saturating_add(length);
        }
        Ok(crc.sum() == self.check)
    }
}

pub fn opened(
    archive: &Object<'_>,
    read_apart: Option<Object<'_>>,
    decoder_memory: &DecoderMemory,
) -> Result<Opened, InputError> {
    let Some(next) = next_header(archive)? else {
        return Ok(Opened::NoNextHeader);
    };
    if next.length == 0 {
        let says_it_is_empty = next.offset == 0 && start_header(archive)? == StartHeader::Holds;
        return Ok(if says_it_is_empty {
            Opened::Empty
        } else {
            Opened::NothingWhereItSaysMore
        });
    }
    let Some(ObjectWindow {
        offset: header_at, ..
    }) = next.within(archive)
    else {
        return Ok(Opened::Damaged { at: 0 });
    };
    if next.length > LARGEST_ALLOCATION {
        return Ok(Opened::HeaderBeyondTheLargestAllocation { at: header_at });
    }
    let Ok(_read_header_charged) = decoder_memory.charged(next.length) else {
        return Ok(Opened::HeaderBeyondTheDecoderLimit);
    };
    let mut header = vec![0u8; usize::try_from(next.length).unwrap_or(0)];
    archive.read_at(header_at, &mut header)?;
    if crc32(&header) != next.check {
        return Ok(Opened::Damaged { at: header_at });
    }
    let damaged = Opened::Damaged { at: header_at };
    archive.charge_decoded(header.len())?;
    let meter = HeaderMeter::charging(archive.work());
    let mut reader = paid_reader(&header, decoder_memory, &meter);
    let decoded;
    let _decoded_header_charged;
    let mut header_ended_short = false;
    let mut header_unpacked_from = None;
    let mut beside_the_packed_streams = BesideTheList::Padding;
    match first_property(&mut reader) {
        Ok(FirstProperty::Header) => {}
        Ok(FirstProperty::EncodedHeader) => {
            match encoded_header(archive, read_apart, reader, decoder_memory)? {
                Decoded::Header {
                    bytes,
                    ended_short,
                    unpacked_from,
                    beside_its_streams,
                    charged,
                } => {
                    beside_the_packed_streams = beside_its_streams;
                    decoded = bytes;
                    _decoded_header_charged = charged;
                    header_ended_short = ended_short;
                    header_unpacked_from = Some(unpacked_from);
                }
                Decoded::Refused(refused) => return Ok(refused),
            }
            archive.charge_decoded(decoded.len())?;
            reader = paid_reader(&decoded, decoder_memory, &meter);
            match first_property(&mut reader) {
                Ok(FirstProperty::Header) => {}
                Err(Unread::WorkSpent) => return Err(InputError::WorkSpent),
                Ok(FirstProperty::EncodedHeader | FirstProperty::Other)
                | Err(Unread::Damaged | Unread::BeyondTheAllowance) => return Ok(damaged),
            }
        }
        Ok(FirstProperty::Other) => return Ok(damaged),
        Err(unread) => return left_unread(unread, damaged),
    }
    let (header, mut streams_of_folders) = match archive_header(&mut reader) {
        Ok(read) => read,
        Err(unread) => return left_unread(unread, damaged),
    };
    let Ok(header_charged) = decoder_memory.charged(
        reader
            .held()
            .saturating_mul(HEAP_HELD_PER_HEADER_BYTE_ACCOUNTED),
    ) else {
        return Ok(Opened::HeaderBeyondTheDecoderLimit);
    };
    if let Err(unread) = Walk::paid_through(meter).take_every_file(&header, &mut streams_of_folders)
    {
        return left_unread(unread, damaged);
    }
    if beside_the_packed_streams == BesideTheList::Content {
        reader.holds_content_beside_the_list();
    }
    let data_start = header.streams.data_offset.wrapping_add(START_HEADER_BYTES);
    let beside_the_list = match reader.ended() {
        Ok(beside_the_list) => beside_the_list,
        Err(unread) => return left_unread(unread, damaged),
    };
    Ok(Opened::Archive(Box::new(Archive {
        packs_reach_past_the_header: header.packs_reach_past(header_at),
        header,
        data_start,
        header_ended_short,
        header_unpacked_from,
        beside_the_list,
        _header_charged: header_charged,
    })))
}

fn left_unread(unread: Unread, damaged: Opened) -> Result<Opened, InputError> {
    match unread {
        Unread::Damaged => Ok(damaged),
        Unread::BeyondTheAllowance => Ok(Opened::HeaderBeyondTheDecoderLimit),
        Unread::WorkSpent => Err(InputError::WorkSpent),
    }
}

impl ArchiveHeader {
    fn packs_reach_past(&self, header_at: u64) -> bool {
        let data_start = self.streams.data_offset.wrapping_add(START_HEADER_BYTES);
        data_start
            .checked_add(self.streams.bytes_of_all_packs)
            .is_none_or(|end| end > header_at || data_start < START_HEADER_BYTES)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartHeader {
    Holds,
    Zeroed,
    Fails,
}

pub fn start_header(archive: &Object<'_>) -> Result<StartHeader, InputError> {
    if archive.length() < START_HEADER_BYTES {
        return Ok(StartHeader::Fails);
    }
    let mut start = [0u8; 32];
    archive.read_at(0, &mut start)?;
    let checked = start.get(START_HEADER_CHECKED_FROM..).unwrap_or_default();
    let check = start
        .get(START_HEADER_CHECK_AT..START_HEADER_CHECKED_FROM)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes);
    let after_the_version = start.get(START_HEADER_CHECK_AT..).unwrap_or_default();
    Ok(
        if !start.starts_with(SIGNATURE) || start.get(6) != Some(&MAJOR_VERSION) {
            StartHeader::Fails
        } else if check == Some(crc32(checked)) {
            StartHeader::Holds
        } else if after_the_version.iter().all(|byte| *byte == 0) {
            StartHeader::Zeroed
        } else {
            StartHeader::Fails
        },
    )
}

pub fn next_header(archive: &Object<'_>) -> Result<Option<NextHeader>, InputError> {
    if archive.length() < START_HEADER_BYTES {
        return Ok(None);
    }
    let mut start = [0u8; 32];
    archive.read_at(0, &mut start)?;
    if !start.starts_with(SIGNATURE) || start.get(6) != Some(&MAJOR_VERSION) {
        return Ok(None);
    }
    let field = |at: usize, length: usize| -> u64 {
        start
            .get(at..at.saturating_add(length))
            .unwrap_or_default()
            .iter()
            .rev()
            .fold(0u64, |value, byte| value << 8 | u64::from(*byte))
    };
    let next = NextHeader {
        offset: field(12, 8),
        length: field(20, 8),
        check: u32::try_from(field(28, 4)).unwrap_or(0),
    };
    if field(8, 4) == 0 && next.offset == 0 && next.length == 0 && next.check == 0 {
        return recovered_from_the_end(archive);
    }
    Ok(Some(next))
}

fn recovered_from_the_end(archive: &Object<'_>) -> Result<Option<NextHeader>, InputError> {
    let searched = archive
        .length()
        .saturating_sub(START_HEADER_BYTES)
        .min(RECOVERY_SEARCH_BYTES);
    let from = archive.length().saturating_sub(searched);
    let mut tail = vec![0u8; usize::try_from(searched).unwrap_or(0)];
    archive.read_at(from, &mut tail)?;
    let Some(mark) = tail
        .windows(2)
        .rposition(|pair| HEADER_MARKS.iter().any(|mark| pair == mark))
    else {
        return Ok(None);
    };
    let header = tail.get(mark..).unwrap_or_default();
    Ok(Some(NextHeader {
        offset: from
            .saturating_add(u64::try_from(mark).unwrap_or(0))
            .saturating_sub(START_HEADER_BYTES),
        length: header.length(),
        check: crc32(header),
    }))
}

enum Decoded {
    Header {
        bytes: Vec<u8>,
        ended_short: bool,
        unpacked_from: PackedRead,
        beside_its_streams: BesideTheList,
        charged: HistoryCharged,
    },
    Refused(Opened),
}

fn encoded_header(
    archive: &Object<'_>,
    read_apart: Option<Object<'_>>,
    mut reader: HeaderReader<'_>,
    decoder_memory: &DecoderMemory,
) -> Result<Decoded, InputError> {
    let largest_history = decoder_memory.room_left();
    let unopened = Opened::Damaged { at: 0 };
    let (streams, mut streams_of_folders) = match streams_info(&mut reader) {
        Ok(read) => read,
        Err(unread) => return left_unread(unread, unopened).map(Decoded::Refused),
    };
    let damaged = Decoded::Refused(unopened);
    let (Some(folder), Some(pack_sizes)) = (streams.folders.only_one(), &streams.pack_sizes) else {
        return Ok(damaged);
    };
    let decoding = folder.decoding();
    match decoding {
        Decoding::Decoded(_) | Decoding::DecodedInFourStreams(_) => {}
        Decoding::Fails => return Ok(damaged),
        Decoding::Encrypted => return Ok(Decoded::Refused(Opened::Encrypted)),
    }
    let length = folder.unpack_size();
    if length == 0 || length > LARGEST_ALLOCATION {
        return Ok(damaged);
    }
    if length > largest_history || decoding.model_memory() > largest_history {
        return Ok(Decoded::Refused(Opened::HeaderBeyondTheDecoderLimit));
    }
    let Ok(charged) = decoder_memory.charged(length.saturating_mul(DECODED_HEADER_GROWTH)) else {
        return Ok(Decoded::Refused(Opened::HeaderBeyondTheDecoderLimit));
    };
    let first_offset = streams.data_offset.wrapping_add(START_HEADER_BYTES);
    let Some(source) = packs_from(first_offset, pack_sizes, folder.pack_streams.len())
        .and_then(|packs| FolderSource::of(&decoding, folder, &packs, CoderHistory::HeldInMemory))
    else {
        return Ok(damaged);
    };
    let mut bytes = FolderBytes::new(
        archive.clone(),
        source,
        Reading::First,
        decoder_memory.clone(),
    )
    .accounting_for_its_end_through(read_apart);
    let mut decoded = Vec::new();
    while bytes.pull(&mut decoded)? {}
    match bytes.ending() {
        Ending::Whole => {}
        Ending::HistoryOutgrown => {
            return Ok(Decoded::Refused(Opened::HeaderBeyondTheDecoderLimit));
        }
        Ending::Going | Ending::Failed => return Ok(damaged),
    }
    if folder.check.is_some_and(|check| crc32(&decoded) != check) {
        return Ok(damaged);
    }
    streams_of_folders.taken();
    let beside_its_streams = match reader.ended() {
        Ok(beside_its_streams) => beside_its_streams,
        Err(unread) => {
            return left_unread(unread, Opened::Damaged { at: 0 }).map(Decoded::Refused);
        }
    };
    Ok(Decoded::Header {
        bytes: decoded,
        ended_short: bytes.ended_short(),
        unpacked_from: bytes.packed_read(),
        beside_its_streams,
        charged,
    })
}

fn paid_reader<'h>(
    header: &'h [u8],
    decoder_memory: &DecoderMemory,
    meter: &HeaderMeter,
) -> HeaderReader<'h> {
    HeaderReader::new(header, allowance(header, decoder_memory), meter.clone())
}

fn allowance(header: &[u8], decoder_memory: &DecoderMemory) -> u64 {
    u64::try_from(header.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(HELD_PER_HEADER_BYTE)
        .min(decoder_memory.room_left() / HEAP_HELD_PER_HEADER_BYTE_ACCOUNTED)
}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}
