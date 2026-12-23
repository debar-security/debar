use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::crc16::Crc16;
use crate::lha::followed_before::{
    ChainsFollowed, Checks, Followed, FollowedBefore, Link, digested_from,
};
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
const LEVEL_3_WORD: [u8; 2] = [4, 0];
const LARGEST_NAME: usize = 65_535;
const BYTES_READ_AHEAD: u64 = 512;
const BYTES_READ_AHEAD_FOR_ONE_EXTENSION: u64 = 32;
const UNITS_FOR_A_HEADER: u64 = 64;
const UNITS_FOR_AN_EXTENSION: u64 = 12;
const BYTES_NAMED_FOR_A_UNIT: u64 = 2;
pub const COMMON: u8 = 0x00;
pub const FILE_NAME: u8 = 0x01;
pub const FOLDER: u8 = 0x02;
pub const LARGE_SIZES: u8 = 0x42;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAs {
    TheReferenceReadsIt,
    TheHeaderMeasuresItself,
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
    next_size_is_as_written: bool,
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
            next_size_is_as_written: true,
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
        self.next_size_is_as_written = kind != COMMON || contents > 0;
        self.next_size = if self.next_size_is_as_written {
            next_size
        } else {
            next_size & !u64::from(u16::MAX)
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
    before: &mut FollowedBefore,
) -> Result<Read, InputError> {
    header_at(archive, at, ReadAs::TheHeaderMeasuresItself, Some(before))
}

#[cfg(test)]
pub fn header_that_measures_itself_with_nothing_followed_before_at(
    archive: &Object<'_>,
    at: u64,
) -> Result<Read, InputError> {
    header_at(archive, at, ReadAs::TheHeaderMeasuresItself, None)
}

fn header_at(
    archive: &Object<'_>,
    at: u64,
    read_as: ReadAs,
    before: Option<&mut FollowedBefore>,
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
        Some(0 | 1) if first != 0 => small_header(&mut bytes, at, &fixed, before)?,
        Some(2 | 3) => large_header(&mut bytes, at, &fixed, read_as, before)?,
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
    before: Option<&mut FollowedBefore>,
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
    if summed != sum {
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
        next_size_is_as_written: true,
    };
    with_its_extensions(bytes, at, header, None, before)
}

fn large_header(
    bytes: &mut BytesAhead<'_, '_>,
    at: u64,
    fixed: &[u8; FIXED_FIELDS],
    read_as: ReadAs,
    before: Option<&mut FollowedBefore>,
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
        next_size_is_as_written: true,
    };
    with_its_extensions(bytes, at, header, Some(Measured { whole, read_as }), before)
}

#[derive(Clone, Copy)]
struct Measured {
    whole: u64,
    read_as: ReadAs,
}

fn with_its_extensions(
    bytes: &mut BytesAhead<'_, '_>,
    at: u64,
    mut header: Header,
    measured: Option<Measured>,
    before: Option<&mut FollowedBefore>,
) -> Result<Option<Header>, InputError> {
    let chain_at = header.extensions.next_at;
    let room_ends_at = measured.map_or_else(
        || chain_at.saturating_add(header.packed_size),
        |measured| at.saturating_add(measured.whole).saturating_add(2),
    );
    let (chains, digests) = before
        .map(|before| (&mut before.chains, &mut before.digests))
        .unzip();
    let Some(chain) = followed(header.extensions, room_ends_at, bytes, chains)? else {
        return Ok(None);
    };
    header.data_at = chain.to.at;
    if measured.is_none() {
        let extensions = header.data_at.saturating_sub(chain_at);
        header.packed_size = header.packed_size.saturating_sub(extensions);
    }
    if let Some(measured) = measured
        && !measured.end_agrees(&mut header, at, bytes.archive.length())
    {
        return Ok(None);
    }
    if let Checks::One { at: check_at } = chain.checks {
        let check: [u8; 2] = bytes.array_at(check_at)?.unwrap_or_default();
        let whole = match digests {
            Some(digests) => digests.between(bytes.archive, at, header.data_at)?,
            None => digested_from(Crc16::default(), bytes.archive, at, header.data_at)?,
        };
        let behind_it = header.data_at.saturating_sub(check_at.saturating_add(2));
        let with_it_blank = whole.without(Crc16::of(&check).followed_by_blanks(behind_it));
        if with_it_blank.value() != u16::from_le_bytes(check) {
            return Ok(None);
        }
    }
    named_and_sized_by_its_extensions(bytes, header, measured.is_some()).map(Some)
}

fn followed(
    from: Extensions,
    room_ends_at: u64,
    bytes: &mut BytesAhead<'_, '_>,
    mut before: Option<&mut ChainsFollowed>,
) -> Result<Option<Followed>, InputError> {
    let sizes_are_large = from.size_bytes > 2;
    let mut chain = from;
    let mut checks = Checks::None;
    let mut passed: Vec<(u64, Checks)> = Vec::new();
    let mut steps = 0u64;
    let mut is_whole = false;
    loop {
        if chain.next_size == 0 {
            is_whole = chain.next_at <= room_ends_at;
            break;
        }
        if chain.next_at.saturating_add(chain.next_size) > room_ends_at || checks == Checks::More {
            break;
        }
        if let Some(before) = before.as_deref_mut()
            && chain.next_size_is_as_written
        {
            let followed = before.from(sizes_are_large, chain.next_at);
            if followed.is_some() || steps >= before.steps_between_entries() {
                passed.push((chain.next_at, Checks::None));
                steps = 0;
            }
            if let Some(followed) = followed
                && followed.to.at > chain.next_at
            {
                bytes
                    .archive
                    .work()
                    .charge_within_the_budget(UNITS_FOR_AN_EXTENSION)?;
                found_on_the_way(&mut checks, &mut passed, followed.checks);
                chain.next_at = followed.to.at;
                chain.next_size = u64::from(followed.to.size);
                chain.next_size_is_as_written = followed.to.size_is_as_written;
                continue;
            }
        }
        let Ok(Some(extension)) = chain.next_from(bytes)? else {
            break;
        };
        steps = steps.saturating_add(1);
        if extension.kind == COMMON {
            let check = Checks::One {
                at: extension.contents.offset,
            };
            found_on_the_way(&mut checks, &mut passed, check);
        }
    }
    let to = Link {
        at: chain.next_at,
        size: u32::try_from(chain.next_size).unwrap_or(u32::MAX),
        size_is_as_written: chain.next_size_is_as_written,
    };
    if let Some(before) = before {
        before.remember(sizes_are_large, &passed, to);
    }
    Ok((is_whole && checks != Checks::More).then_some(Followed { to, checks }))
}

fn found_on_the_way(checks: &mut Checks, passed: &mut [(u64, Checks)], more: Checks) {
    *checks = checks.and(more);
    if let Some((_, to_the_next)) = passed.last_mut() {
        *to_the_next = to_the_next.and(more);
    }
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
            COMMON => header.reads_one_way &= extension.contents.length > 0,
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

impl Measured {
    fn end_agrees(self, header: &mut Header, at: u64, archive_length: u64) -> bool {
        let read = header.data_at.saturating_sub(at);
        if self.whole == read {
            return true;
        }
        if header.level == 3 {
            header.reads_one_way = false;
            if self.read_as == ReadAs::TheHeaderMeasuresItself {
                header.data_at = at.saturating_add(self.whole.max(read));
            }
            return header.data_at <= archive_length;
        }
        if self.whole == read.saturating_sub(2) {
            return true;
        }
        let one_byte_of_padding = self.whole == read.saturating_add(1);
        header.reads_one_way &= one_byte_of_padding;
        header.data_at = at.saturating_add(self.whole);
        (one_byte_of_padding || self.read_as == ReadAs::TheHeaderMeasuresItself)
            && header.data_at <= archive_length
    }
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
