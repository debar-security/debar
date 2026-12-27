use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::crc16::Crc16;
use crate::lha::digests::{Digests, digested_from};
use crate::lha::names::NameParts;
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const METHOD_AT: u64 = 2;
pub const METHOD_BYTES: usize = 5;
pub const MADE_ON_AN_AMIGA: u8 = b'A';
pub const DIRECTORY: [u8; METHOD_BYTES] = *b"-lhd-";
const FIXED_FIELDS: usize = 21;
const SIZE_FIELD_OF_A_SMALL_HEADER: usize = 2;
const LEVEL_0_BESIDE_THE_NAME: usize = 22;
const LEVEL_1_BESIDE_THE_NAME: usize = 25;
pub const LEVEL_3_WORD: [u8; 2] = [4, 0];
const LARGEST_NAME: usize = 65_535;
const BYTES_READ_AHEAD: u64 = 512;
const BYTES_READ_AHEAD_FOR_ONE_EXTENSION: u64 = 32;
const UNITS_FOR_A_HEADER: u64 = 64;
const UNITS_FOR_AN_EXTENSION: u64 = 12;
const MOST_EXTENSIONS_BEHIND_A_MARK: u32 = 32;
const EXTENSIONS_JUDGED_WITHOUT_A_MARK: u32 = 4;
const BYTES_NAMED_FOR_A_UNIT: u64 = 2;
pub const COMMON: u8 = 0x00;
pub const CHECK_BYTES: u64 = 2;
pub const FILE_NAME: u8 = 0x01;
pub const FOLDER: u8 = 0x02;
pub const LARGE_SIZES: u8 = 0x42;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAs {
    TheReferenceReadsIt,
    TheHeaderMeasuresItself,
    TwoBytesOfItsMarkAreLost { first_at: usize },
}

impl ReadAs {
    const fn most_extensions(self) -> Option<u32> {
        match self {
            Self::TheReferenceReadsIt => None,
            Self::TheHeaderMeasuresItself => Some(MOST_EXTENSIONS_BEHIND_A_MARK),
            Self::TwoBytesOfItsMarkAreLost { .. } => Some(EXTENSIONS_JUDGED_WITHOUT_A_MARK),
        }
    }

    const fn lost_bytes_at(self) -> Option<usize> {
        match self {
            Self::TwoBytesOfItsMarkAreLost { first_at } => Some(first_at),
            Self::TheReferenceReadsIt | Self::TheHeaderMeasuresItself => None,
        }
    }
}

#[derive(Debug)]
pub enum Read {
    Header(Header),
    EndOfTheArchive,
    Broken,
}

#[derive(Debug)]
pub struct Header {
    pub method: [u8; METHOD_BYTES],
    pub level: u8,
    pub made_on: u8,
    pub packed_size: u64,
    pub size: u64,
    pub crc: u16,
    pub name: Vec<u8>,
    pub base_name: ObjectWindow,
    pub beside_the_name: ObjectWindow,
    pub extensions: Extensions,
    pub data_at: u64,
    pub reads_one_way: bool,
}

impl Header {
    pub const fn ends_at(&self) -> u64 {
        self.data_at.saturating_add(self.packed_size)
    }

    pub fn data_in(&self, archive: &Object<'_>) -> ObjectWindow {
        let offset = self.data_at.min(archive.length());
        ObjectWindow {
            offset,
            length: archive
                .length()
                .saturating_sub(offset)
                .min(self.packed_size),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Extensions {
    next_at: u64,
    next_size: u64,
    size_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Extension {
    pub kind: u8,
    pub contents: ObjectWindow,
    size: u64,
}

impl Extensions {
    const fn none() -> Self {
        Self {
            next_at: 0,
            next_size: 0,
            size_bytes: 2,
        }
    }

    pub fn next_in(&mut self, archive: &Object<'_>) -> Result<Option<Extension>, InputError> {
        Ok(self
            .next_from(&mut BytesAhead::of(
                archive,
                BYTES_READ_AHEAD_FOR_ONE_EXTENSION,
            ))?
            .ok()
            .flatten())
    }

    fn next_from(
        &mut self,
        bytes: &mut BytesAhead<'_, '_>,
    ) -> Result<Result<Option<Extension>, Broken>, InputError> {
        let size = self.next_size;
        if size == 0 {
            return Ok(Ok(None));
        }
        bytes
            .archive
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_EXTENSION)?;
        let at = self.next_at;
        let ends_at = at.saturating_add(size);
        let Some(contents) = size.checked_sub(self.size_bytes.saturating_add(1)) else {
            return Ok(Err(Broken));
        };
        if ends_at > bytes.archive.length() {
            return Ok(Err(Broken));
        }
        let Some([kind]) = bytes.array_at(at)? else {
            return Ok(Err(Broken));
        };
        let Some(next_size) = self.size_field_before(ends_at, bytes)? else {
            return Ok(Err(Broken));
        };
        self.next_at = ends_at;
        self.next_size = match contents {
            0 if kind == COMMON => next_size & !u64::from(u16::MAX),
            1 if kind == COMMON => next_size & !u64::from(u8::MAX),
            _ => next_size,
        };
        Ok(Ok(Some(Extension {
            kind,
            contents: ObjectWindow {
                offset: at.saturating_add(1),
                length: contents,
            },
            size,
        })))
    }

    fn size_field_before(
        &self,
        ends_at: u64,
        bytes: &mut BytesAhead<'_, '_>,
    ) -> Result<Option<u64>, InputError> {
        let at = ends_at.saturating_sub(self.size_bytes);
        Ok(if self.size_bytes == 2 {
            bytes
                .array_at(at)?
                .map(|size| u64::from(u16::from_le_bytes(size)))
        } else {
            bytes
                .array_at(at)?
                .map(|size| u64::from(u32::from_le_bytes(size)))
        })
    }
}

struct Broken;

struct BytesAhead<'a, 'o> {
    archive: &'a Object<'o>,
    held: Vec<u8>,
    held_at: u64,
    read_ahead: u64,
}

impl<'a, 'o> BytesAhead<'a, 'o> {
    const fn of(archive: &'a Object<'o>, read_ahead: u64) -> Self {
        Self {
            read_ahead,
            archive,
            held: Vec::new(),
            held_at: 0,
        }
    }

    fn bytes_at(&mut self, at: u64, length: usize) -> Result<Option<&[u8]>, InputError> {
        let wanted = u64::try_from(length).unwrap_or(u64::MAX);
        let left = self.archive.length().saturating_sub(at);
        if wanted > left {
            return Ok(None);
        }
        let held = self
            .held_at
            .saturating_add(u64::try_from(self.held.len()).unwrap_or(0));
        if at < self.held_at || at.saturating_add(wanted) > held {
            let ahead = wanted.max(self.read_ahead).min(left);
            self.held.clear();
            self.held.resize(usize::try_from(ahead).unwrap_or(0), 0);
            self.archive.read_at(at, &mut self.held)?;
            self.held_at = at;
        }
        let from = usize::try_from(at.saturating_sub(self.held_at)).unwrap_or(usize::MAX);
        Ok(self.held.get(from..from.saturating_add(length)))
    }

    fn array_at<const N: usize>(&mut self, at: u64) -> Result<Option<[u8; N]>, InputError> {
        Ok(self
            .bytes_at(at, N)?
            .and_then(|bytes| bytes.first_chunk::<N>().copied()))
    }

    fn window(&mut self, window: ObjectWindow, most: usize) -> Result<&[u8], InputError> {
        let length = usize::try_from(window.length)
            .unwrap_or(usize::MAX)
            .min(most);
        Ok(self.bytes_at(window.offset, length)?.unwrap_or_default())
    }
}

pub fn header_the_reference_reads_at(archive: &Object<'_>, at: u64) -> Result<Read, InputError> {
    header_at(archive, at, ReadAs::TheReferenceReadsIt, None)
}

pub fn header_that_measures_itself_at(
    archive: &Object<'_>,
    at: u64,
    digests: &mut Digests,
) -> Result<Read, InputError> {
    header_at(archive, at, ReadAs::TheHeaderMeasuresItself, Some(digests))
}

pub fn starts_an_archive(object: &Object<'_>) -> Result<bool, InputError> {
    Ok(match header_the_reference_reads_at(object, 0)? {
        Read::Header(header) => matches!(header.method, [b'-', b'l' | b'p', .., b'-']),
        Read::EndOfTheArchive | Read::Broken => false,
    })
}

pub fn a_header_was_at(
    archive: &Object<'_>,
    at: u64,
    first_lost_byte_at: usize,
) -> Result<bool, InputError> {
    let read_as = ReadAs::TwoBytesOfItsMarkAreLost {
        first_at: first_lost_byte_at,
    };
    let read = header_at(archive, at, read_as, None)?;
    Ok(matches!(read, Read::Header(_)))
}

fn header_at(
    archive: &Object<'_>,
    at: u64,
    read_as: ReadAs,
    digests: Option<&mut Digests>,
) -> Result<Read, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
    let mut bytes = BytesAhead::of(archive, BYTES_READ_AHEAD);
    let Some([first]) = bytes.array_at(at)? else {
        return Ok(Read::EndOfTheArchive);
    };
    if first == 0 && read_as == ReadAs::TheReferenceReadsIt {
        return Ok(Read::EndOfTheArchive);
    }
    let Some(fixed) = bytes.array_at::<FIXED_FIELDS>(at)? else {
        return Ok(Read::Broken);
    };
    let read = match fixed.last() {
        Some(0 | 1) if first != 0 => small_header(&mut bytes, at, &fixed, read_as, digests)?,
        Some(2 | 3) => large_header(&mut bytes, at, &fixed, read_as, digests)?,
        _ => None,
    };
    Ok(read.map_or(Read::Broken, Read::Header))
}

fn fixed_part(fixed: &[u8; FIXED_FIELDS], at: u64) -> Header {
    let fields = Fields::of(fixed);
    let nowhere = ObjectWindow {
        offset: at,
        length: 0,
    };
    let mut method = [0; METHOD_BYTES];
    for (slot, byte) in method.iter_mut().zip(fixed.iter().skip(2)) {
        *slot = *byte;
    }
    Header {
        method,
        level: fixed.last().copied().unwrap_or(0),
        made_on: 0,
        packed_size: u64::from(fields.u32_at(7)),
        size: u64::from(fields.u32_at(11)),
        crc: 0,
        name: Vec::new(),
        base_name: nowhere,
        beside_the_name: nowhere,
        extensions: Extensions::none(),
        data_at: at,
        reads_one_way: true,
    }
}

fn small_header(
    bytes: &mut BytesAhead<'_, '_>,
    at: u64,
    fixed: &[u8; FIXED_FIELDS],
    read_as: ReadAs,
    digests: Option<&mut Digests>,
) -> Result<Option<Header>, InputError> {
    let [size, sum, ..] = *fixed;
    let mut header = fixed_part(fixed, at);
    let whole = usize::from(size).saturating_add(SIZE_FIELD_OF_A_SMALL_HEADER);
    let Some(small) = bytes.bytes_at(at, whole)? else {
        return Ok(None);
    };
    let summed = small
        .iter()
        .skip(SIZE_FIELD_OF_A_SMALL_HEADER)
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    let name_length = usize::from(small.get(FIXED_FIELDS).copied().unwrap_or(0));
    let beside_the_name = if header.level == 0 {
        LEVEL_0_BESIDE_THE_NAME
    } else {
        LEVEL_1_BESIDE_THE_NAME
    };
    let Some(more) = usize::from(size).checked_sub(beside_the_name.saturating_add(name_length))
    else {
        return Ok(None);
    };
    let sum_agrees = read_as.lost_bytes_at().map_or(summed == sum, |first_at| {
        sum_agrees_with_a_mark_restored(sum.wrapping_sub(summed), fixed, first_at)
    });
    if !sum_agrees {
        return Ok(None);
    }
    let fields = Fields::of(small);
    let name_at = FIXED_FIELDS.saturating_add(1);
    let crc_at = name_at.saturating_add(name_length);
    header.crc = fields.u16_at(crc_at);
    let made_on_at = crc_at.saturating_add(2);
    let has_a_system_byte = header.level == 1 || more > 0;
    if has_a_system_byte {
        header.made_on = small.get(made_on_at).copied().unwrap_or(0);
    }
    let place = |from: usize, length: usize| ObjectWindow {
        offset: at.saturating_add(u64::try_from(from).unwrap_or(0)),
        length: u64::try_from(length).unwrap_or(0),
    };
    header.base_name = place(name_at, name_length);
    let more = if header.level == 0 {
        more.saturating_sub(1)
    } else {
        more
    };
    header.beside_the_name = place(made_on_at.saturating_add(1), more);
    let first_size = if header.level == 1 {
        fields.u16_at(whole.saturating_sub(2))
    } else {
        0
    };
    header.data_at = place(whole, 0).offset;
    header.extensions = Extensions {
        next_at: header.data_at,
        next_size: u64::from(first_size),
        size_bytes: 2,
    };
    with_its_extensions(bytes, at, header, None, read_as, digests)
}

fn sum_agrees_with_a_mark_restored(
    lacking: u8,
    fixed: &[u8; FIXED_FIELDS],
    first_lost_at: usize,
) -> bool {
    let lost = |header: &[u8]| {
        let bytes = header.iter().skip(first_lost_at).take(2);
        bytes.fold(0u8, |sum, byte| sum.wrapping_add(*byte))
    };
    [*b"\0\0-lh", *b"\0\0-lz", *b"\0\0-pm"]
        .iter()
        .any(|whole| lost(whole).wrapping_sub(lost(fixed)) == lacking)
}

fn large_header(
    bytes: &mut BytesAhead<'_, '_>,
    at: u64,
    fixed: &[u8; FIXED_FIELDS],
    read_as: ReadAs,
    digests: Option<&mut Digests>,
) -> Result<Option<Header>, InputError> {
    const LEVEL_2: usize = 26;
    const LEVEL_3: usize = 32;
    let mut header = fixed_part(fixed, at);
    let (whole, first_size, size_bytes, chain_at) = if header.level == 2 {
        let Some(all) = bytes.array_at::<LEVEL_2>(at)? else {
            return Ok(None);
        };
        let fields = Fields::of(&all);
        (
            u64::from(fields.u16_at(0)),
            u64::from(fields.u16_at(24)),
            2,
            LEVEL_2,
        )
    } else {
        let Some(all) = bytes.array_at::<LEVEL_3>(at)? else {
            return Ok(None);
        };
        if !all.starts_with(&LEVEL_3_WORD) {
            return Ok(None);
        }
        let fields = Fields::of(&all);
        (
            u64::from(fields.u32_at(24)),
            u64::from(fields.u32_at(28)),
            4,
            LEVEL_3,
        )
    };
    let chain = u64::try_from(chain_at).unwrap_or(0);
    if whole < chain.saturating_add(first_size) {
        return Ok(None);
    }
    let [crc_low, crc_high, made_on] = bytes
        .array_at(at.saturating_add(u64::try_from(FIXED_FIELDS).unwrap_or(0)))?
        .unwrap_or_default();
    header.crc = u16::from_le_bytes([crc_low, crc_high]);
    header.made_on = made_on;
    header.data_at = at.saturating_add(chain);
    header.extensions = Extensions {
        next_at: header.data_at,
        next_size: first_size,
        size_bytes,
    };
    with_its_extensions(bytes, at, header, Some(whole), read_as, digests)
}

fn with_its_extensions(
    bytes: &mut BytesAhead<'_, '_>,
    at: u64,
    mut header: Header,
    stated_length: Option<u64>,
    read_as: ReadAs,
    digests: Option<&mut Digests>,
) -> Result<Option<Header>, InputError> {
    let chain_at = header.extensions.next_at;
    let room_ends_at = stated_length.map_or_else(
        || chain_at.saturating_add(header.packed_size),
        |whole| at.saturating_add(whole).saturating_add(2),
    );
    let Some(chain) = followed(header.extensions, room_ends_at, read_as, bytes)? else {
        return Ok(None);
    };
    header.data_at = chain.ends_at;
    if stated_length.is_none() {
        let extensions = header.data_at.saturating_sub(chain_at);
        header.packed_size = header.packed_size.saturating_sub(extensions);
    }
    if let Some(whole) = stated_length
        && !end_agrees(whole, read_as, &mut header, at, bytes.archive.length())
    {
        return Ok(None);
    }
    if read_as.lost_bytes_at().is_some() {
        return Ok(Some(header));
    }
    if let Some(check_at) = chain.check_at {
        let check: [u8; 2] = bytes.array_at(check_at)?.unwrap_or_default();
        let whole = match digests {
            Some(digests) => digests.between(bytes.archive, at, header.data_at)?,
            None => digested_from(Crc16::default(), bytes.archive, at, header.data_at)?,
        };
        let behind_it = header
            .data_at
            .saturating_sub(check_at.saturating_add(CHECK_BYTES));
        let with_it_blank = whole.without(Crc16::of(&check).followed_by_blanks(behind_it));
        if with_it_blank.value() != u16::from_le_bytes(check) {
            return Ok(None);
        }
    }
    named_and_sized_by_its_extensions(bytes, header, stated_length.is_some()).map(Some)
}

struct Followed {
    ends_at: u64,
    check_at: Option<u64>,
}

fn followed(
    mut chain: Extensions,
    room_ends_at: u64,
    read_as: ReadAs,
    bytes: &mut BytesAhead<'_, '_>,
) -> Result<Option<Followed>, InputError> {
    let mut check_at = None;
    let mut extensions = 0u32;
    while chain.next_size > 0 {
        if read_as.most_extensions() == Some(extensions) {
            if read_as.lost_bytes_at().is_some() {
                break;
            }
            return Ok(None);
        }
        if chain.next_at.saturating_add(chain.next_size) > room_ends_at {
            return Ok(None);
        }
        let Ok(Some(extension)) = chain.next_from(bytes)? else {
            return Ok(None);
        };
        extensions = extensions.saturating_add(1);
        if extension.kind == COMMON && check_at.replace(extension.contents.offset).is_some() {
            return Ok(None);
        }
    }
    Ok((chain.next_at <= room_ends_at).then_some(Followed {
        ends_at: chain.next_at,
        check_at,
    }))
}

fn named_and_sized_by_its_extensions(
    bytes: &mut BytesAhead<'_, '_>,
    mut header: Header,
    is_measured: bool,
) -> Result<Header, InputError> {
    let mut parts = NameParts::default();
    let mut room_for_names = LARGEST_NAME;
    let mut chain = header.extensions;
    while let Ok(Some(extension)) = chain.next_from(bytes)? {
        match extension.kind {
            COMMON => header.reads_one_way &= extension.contents.length >= CHECK_BYTES,
            FILE_NAME => {
                charge_a_name(bytes, extension.contents)?;
                header.reads_one_way &= fits(extension.contents, LARGEST_NAME);
                let name = bytes.window(extension.contents, LARGEST_NAME)?;
                parts.file_is(as_named_on(header.made_on, name));
            }
            FOLDER => {
                charge_a_name(bytes, extension.contents)?;
                header.reads_one_way &= fits(extension.contents, room_for_names);
                let folder = bytes.window(extension.contents, room_for_names)?;
                parts.folder_follows(folder);
                room_for_names = room_for_names.saturating_sub(folder.len());
            }
            LARGE_SIZES if is_measured && extension.size > 16 => {
                let [packed_size, size] = bytes
                    .array_at::<16>(extension.contents.offset)?
                    .map_or([0, 0], |sizes| two_large_sizes(&sizes));
                header.packed_size = packed_size;
                header.size = size;
            }
            _ => {}
        }
    }
    let base_name = bytes.window(header.base_name, LARGEST_NAME)?;
    header.name = parts.joined(as_named_on(header.made_on, base_name));
    Ok(header)
}

fn end_agrees(
    whole: u64,
    read_as: ReadAs,
    header: &mut Header,
    at: u64,
    archive_length: u64,
) -> bool {
    let measures_itself = read_as != ReadAs::TheReferenceReadsIt;
    let read = header.data_at.saturating_sub(at);
    if whole == read {
        return true;
    }
    if header.level == 3 {
        header.reads_one_way = false;
        if measures_itself {
            header.data_at = at.saturating_add(whole.max(read));
        }
        return header.data_at <= archive_length;
    }
    if whole == read.saturating_sub(2) {
        return true;
    }
    let one_byte_of_padding = whole == read.saturating_add(1);
    header.reads_one_way &= one_byte_of_padding;
    header.data_at = at.saturating_add(whole);
    (one_byte_of_padding || measures_itself) && header.data_at <= archive_length
}

fn charge_a_name(bytes: &BytesAhead<'_, '_>, name: ObjectWindow) -> Result<(), InputError> {
    let read = name
        .length
        .min(u64::try_from(LARGEST_NAME).unwrap_or(u64::MAX));
    bytes
        .archive
        .work()
        .charge_within_the_budget(read / BYTES_NAMED_FOR_A_UNIT)
}

fn fits(window: ObjectWindow, room: usize) -> bool {
    usize::try_from(window.length).is_ok_and(|length| length <= room)
}

pub fn as_named_on(made_on: u8, name: &[u8]) -> &[u8] {
    if made_on != MADE_ON_AN_AMIGA {
        return name;
    }
    name.split(|byte| *byte == 0).next().unwrap_or(name)
}

fn two_large_sizes(sizes: &[u8; 16]) -> [u64; 2] {
    let fields = Fields::of(sizes);
    let large = |at: usize| {
        u64::from(fields.u32_at(at)) | u64::from(fields.u32_at(at.saturating_add(4))) << 32
    };
    [large(0), large(8)]
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use debar_matching::WorkMeter;

    use super::*;

    const COMMENT: u8 = 0x3f;
    const PACKED_SIZE: u32 = 70_000;
    const SIZE: u32 = 90_000;

    struct Written {
        bytes: Vec<u8>,
        ends_at: u64,
    }

    const fn width(level: u8) -> usize {
        if level == 3 { 4 } else { 2 }
    }

    fn sized(level: u8, size: usize) -> Vec<u8> {
        u32::try_from(size).unwrap().to_le_bytes()[..width(level)].to_vec()
    }

    fn written(level: u8, extensions: &[(u8, Vec<u8>)], stated: i64) -> Written {
        let size_of = |place: usize| {
            let next = extensions.get(place);
            next.map_or(0, |(_, contents)| 1 + contents.len() + width(level))
        };
        let mut chain = sized(level, size_of(0));
        for (place, (kind, contents)) in extensions.iter().enumerate() {
            chain.push(*kind);
            chain.extend_from_slice(contents);
            chain.extend_from_slice(&sized(level, size_of(place + 1)));
        }
        let fixed = [0, 0, 26, 32][usize::from(level)];
        let whole = i64::try_from(fixed + chain.len() - width(level)).unwrap();
        let stated = u32::try_from(whole + stated).unwrap();
        let mut bytes = b"\0\0-lh5-".to_vec();
        let more = u32::try_from(chain.len() - width(level)).unwrap();
        let packed_size = PACKED_SIZE + if level == 1 { more } else { 0 };
        bytes.extend_from_slice(&packed_size.to_le_bytes());
        bytes.extend_from_slice(&SIZE.to_le_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0, 0x20, level]);
        match level {
            1 => {
                bytes.extend_from_slice(&[0, 0, 0, b'M']);
                bytes.extend_from_slice(&chain[..2]);
                bytes[0] = u8::try_from(bytes.len() - 2).unwrap();
                bytes[1] = bytes[2..].iter().fold(0, |sum, b| sum.wrapping_add(*b));
                bytes.extend_from_slice(&chain[2..]);
            }
            2 => {
                bytes[..2].copy_from_slice(&stated.to_le_bytes()[..2]);
                bytes.extend_from_slice(&[0, 0, b'M']);
                bytes.extend_from_slice(&chain);
            }
            _ => {
                bytes[..2].copy_from_slice(&LEVEL_3_WORD);
                bytes.extend_from_slice(&[0, 0, b'M']);
                bytes.extend_from_slice(&stated.to_le_bytes());
                bytes.extend_from_slice(&chain);
            }
        }
        let ends_at = u64::try_from(bytes.len()).unwrap();
        bytes.extend_from_slice(&[0; 400]);
        Written { bytes, ends_at }
    }

    fn both_readings(bytes: &[u8]) -> [Option<Header>; 2] {
        let archive = Object::held(bytes.to_vec(), WorkMeter::unlimited());
        [
            header_the_reference_reads_at(&archive, 0).unwrap(),
            header_that_measures_itself_at(&archive, 0, &mut Digests::none()).unwrap(),
        ]
        .map(|read| match read {
            Read::Header(header) => Some(header),
            Read::EndOfTheArchive | Read::Broken => None,
        })
    }

    fn ends_and_ways(bytes: &[u8]) -> [Option<(u64, bool)>; 2] {
        both_readings(bytes)
            .map(|header| header.map(|header| (header.data_at, header.reads_one_way)))
    }

    #[test]
    fn a_header_check_counts_as_zeros_also_where_it_covers_the_next_size() {
        for level in 1..=3 {
            for contents in 0..=3 {
                let next_as_read = [0, 0x100, 0x123, 0x123][contents];
                let name = vec![0; 0x123 - 1 - width(level)];
                let mut header =
                    written(level, &[(COMMON, vec![0; contents]), (FILE_NAME, name)], 0);
                let whole = header.ends_at;
                let ends_at = whole - 0x123 + next_as_read;
                let check_at = usize::try_from(whole).unwrap() - 0x123 - width(level) - contents;
                let ends_with = usize::try_from(ends_at).unwrap();
                if level == 2 {
                    header.bytes[..2].copy_from_slice(&ends_at.to_le_bytes()[..2]);
                }
                if level == 3 {
                    header.bytes[24..28].copy_from_slice(&ends_at.to_le_bytes()[..4]);
                }
                header.bytes[check_at..check_at + 2].fill(0);
                let check = Crc16::of(&header.bytes[..ends_with]).value();
                header.bytes[check_at..check_at + 2].copy_from_slice(&check.to_le_bytes());

                assert_eq!(
                    ends_and_ways(&header.bytes),
                    [Some((ends_at, contents >= 2)); 2],
                    "level {level}, a check in {contents} bytes"
                );

                header.bytes[check_at] ^= 1;
                assert_eq!(
                    ends_and_ways(&header.bytes),
                    [None; 2],
                    "level {level}, a wrong check in {contents} bytes"
                );
            }
        }
    }

    #[test]
    fn a_header_may_state_two_bytes_less_or_one_more_than_it_takes() {
        let one = vec![(COMMENT, b"a comment".to_vec())];
        let two = vec![(COMMENT, b"one".to_vec()), (FILE_NAME, b"name".to_vec())];
        for (level, extensions, stated, by_the_reference, by_itself) in [
            (2, &two, 0, Some((0, true)), Some((0, true))),
            (2, &two, 1, Some((1, true)), Some((1, true))),
            (2, &two, 2, None, Some((2, false))),
            (2, &two, 9, None, Some((9, false))),
            (2, &two, -1, None, Some((-1, false))),
            (2, &two, -2, Some((0, true)), Some((0, true))),
            (2, &two, -3, None, None),
            (2, &one, -1, None, None),
            (2, &one, -2, None, None),
            (3, &two, 0, Some((0, true)), Some((0, true))),
            (3, &two, 1, Some((0, false)), Some((1, false))),
            (3, &two, 9, Some((0, false)), Some((9, false))),
            (3, &two, -1, Some((0, false)), Some((0, false))),
            (3, &two, -2, Some((0, false)), Some((0, false))),
            (3, &two, -3, None, None),
            (3, &one, -1, None, None),
        ] {
            let header = written(level, extensions, stated);
            let from_its_end = |read: Option<(i64, bool)>| {
                read.map(|(more, way)| (header.ends_at.checked_add_signed(more).unwrap(), way))
            };
            assert_eq!(
                ends_and_ways(&header.bytes),
                [from_its_end(by_the_reference), from_its_end(by_itself)],
                "level {level}, {} extensions, {stated:+} bytes",
                extensions.len()
            );
        }
    }

    #[test]
    fn large_sizes_are_read_from_sixteen_bytes_or_more_behind_the_kind_above_level_1() {
        let large = [[1u8, 0, 0, 0, 2, 0, 0, 0], [3, 0, 0, 0, 0, 0, 0, 0]].concat();
        let as_written = [u64::from(PACKED_SIZE), u64::from(SIZE)];
        for level in 1..=3 {
            for length in 10..=18 {
                let mut contents = large.clone();
                contents.resize(length, 0);
                let header = written(level, &[(LARGE_SIZES, contents)], 0);
                let is_read = level > 1 && length + width(level) >= 16;
                let sizes = if is_read {
                    [2 << 32 | 1, 3]
                } else {
                    as_written
                };
                for read in both_readings(&header.bytes) {
                    let read = read.unwrap();
                    assert_eq!(
                        [read.packed_size, read.size],
                        sizes,
                        "level {level}, {length} bytes"
                    );
                }
            }
        }
    }

    #[test]
    fn a_header_of_level_3_starts_with_the_size_of_its_sizes() {
        for word in [[4, 0], [4, 1], [5, 0], [0, 0], [2, 0]] {
            let mut header = written(3, &[], 0);
            header.bytes[..2].copy_from_slice(&word);
            let read = (word == LEVEL_3_WORD).then_some((header.ends_at, true));
            assert_eq!(ends_and_ways(&header.bytes), [read; 2], "{word:?}");
        }
    }

    #[test]
    fn a_header_of_256_bytes_ends_the_references_walk_and_is_read_behind_it() {
        let header = written(2, &[(COMMENT, vec![b'c'; 256 - 26 - 3])], 0);
        assert_eq!(header.ends_at, 256);
        assert_eq!(ends_and_ways(&header.bytes), [None, Some((256, true))]);
    }

    #[test]
    fn names_of_more_bytes_than_are_read_are_noted() {
        for (extensions, reads_one_way) in [
            (vec![(FILE_NAME, LARGEST_NAME)], true),
            (vec![(FILE_NAME, LARGEST_NAME + 1)], false),
            (
                vec![(FOLDER, 40_000), (FOLDER, LARGEST_NAME - 40_000)],
                true,
            ),
            (
                vec![(FOLDER, 40_000), (FOLDER, LARGEST_NAME - 39_999)],
                false,
            ),
        ] {
            let extensions: Vec<(u8, Vec<u8>)> = extensions
                .into_iter()
                .map(|(kind, length)| (kind, vec![b'n'; length]))
                .collect();
            for read in both_readings(&written(3, &extensions, 0).bytes) {
                assert_eq!(read.unwrap().reads_one_way, reads_one_way);
            }
        }
    }

    #[test]
    fn a_header_found_by_its_mark_is_followed_through_so_many_extensions_only() {
        let most = usize::try_from(MOST_EXTENSIONS_BEHIND_A_MARK).unwrap();
        for (extensions, is_read) in [(most, true), (most + 1, false)] {
            let header = written(2, &vec![(COMMENT, Vec::new()); extensions], 0);
            let read = both_readings(&header.bytes).map(|read| read.is_some());
            assert_eq!(read, [true, is_read], "{extensions} extensions");
        }
    }
}
