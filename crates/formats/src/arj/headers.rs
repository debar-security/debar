use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;
use memchr::{memchr, memchr_iter, memmem};

use crate::arj::digest::crc_of;
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

const MARK: [u8; 2] = [0x60, 0xea];
const MARK_BYTES: u64 = 2;
const SIZE_BYTES: u64 = 2;
const CHECK_BYTES: u64 = 4;
const FIXED_FIELDS: usize = 30;
const FIXED_BYTES: u64 = 30;
const LARGEST_BASIC_HEADER: u16 = 2600;
const LONGEST_HEADER_AND_THE_NEXT_MARK: u64 = 2612;
const UNITS_FOR_A_HEADER: u64 = 96;
const UNITS_FOR_AN_EXTENDED_HEADER: u64 = 18;
const UNITS_FOR_THE_CHECK_OF_AN_EXTENDED_HEADER: u64 = 30;
const KIND_OF_AN_ARCHIVE_HEADER: u8 = 2;
const GARBLED: u8 = 0x01;
const GOES_ON_IN_THE_NEXT_VOLUME: u8 = 0x04;
const STARTED_IN_AN_EARLIER_VOLUME: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read<T> {
    Header(T),
    EndOfTheArchive { ends_at: u64 },
    Broken { stopped_at: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub name: Vec<u8>,
    pub method: u8,
    pub flags: u8,
    pub kind: u8,
    pub packed_size: u64,
    pub size: u64,
    pub crc: u32,
    pub data_at: u64,
}

impl Member {
    pub const fn describes_an_archive(&self) -> bool {
        self.kind == KIND_OF_AN_ARCHIVE_HEADER
    }

    pub const fn garbled(&self) -> bool {
        self.flags & GARBLED != 0
    }

    pub const fn lies_in_several_volumes(&self) -> bool {
        self.flags & (GOES_ON_IN_THE_NEXT_VOLUME | STARTED_IN_AN_EARLIER_VOLUME) != 0
    }

    pub const fn ends_at(&self) -> u64 {
        self.data_at.saturating_add(self.packed_size)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    pub member: Member,
    pub check_holds: bool,
    pub comment: Option<ObjectWindow>,
    pub extended: Option<ObjectWindow>,
}

struct Basic {
    header_and_check: Vec<u8>,
    after_the_size: u64,
    size: u64,
}

impl Basic {
    fn check_holds(&self) -> bool {
        let Some((header, after)) = usize::try_from(self.size)
            .ok()
            .and_then(|size| self.header_and_check.split_at_checked(size))
        else {
            return false;
        };
        let mut crc = Crc::new();
        crc.update(header);
        after
            .first_chunk::<4>()
            .is_some_and(|check| crc.sum() == u32::from_le_bytes(*check))
    }

    fn first_part(&self) -> usize {
        self.header_and_check
            .first()
            .copied()
            .map_or(0, usize::from)
    }

    fn member(&self, name: Vec<u8>, data_at: u64) -> Member {
        let fields = Fields::of(&self.header_and_check);
        let byte = |at: usize| self.header_and_check.get(at).copied().unwrap_or(0);
        Member {
            name,
            method: byte(5),
            flags: byte(4),
            kind: byte(6),
            packed_size: u64::from(fields.u32_at(12)),
            size: u64::from(fields.u32_at(16)),
            crc: fields.u32_at(20),
            data_at,
        }
    }
}

fn basic_header_at(archive: &Object<'_>, at: u64) -> Result<Read<Basic>, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
    let Some(mark) = read_within(archive, at, MARK_BYTES)? else {
        return Ok(Read::Broken { stopped_at: at });
    };
    let after_the_mark = at.saturating_add(MARK_BYTES);
    if mark != MARK {
        return Ok(Read::Broken {
            stopped_at: after_the_mark,
        });
    }
    let Some(size) = read_within(archive, after_the_mark, SIZE_BYTES)? else {
        return Ok(Read::Broken {
            stopped_at: after_the_mark,
        });
    };
    let size = Fields::of(&size).u16_at(0);
    let after_the_size = after_the_mark.saturating_add(SIZE_BYTES);
    let broken = Ok(Read::Broken {
        stopped_at: after_the_size,
    });
    if size == 0 {
        return Ok(Read::EndOfTheArchive {
            ends_at: after_the_size,
        });
    }
    if size > LARGEST_BASIC_HEADER {
        return broken;
    }
    let size = u64::from(size);
    let left = archive.length().saturating_sub(after_the_size);
    let wanted = size.saturating_add(CHECK_BYTES).max(FIXED_BYTES);
    if left < size.saturating_add(SIZE_BYTES) {
        return broken;
    }
    let present = wanted.min(left);
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Searched, present)?;
    let Some(header_and_check) = read_within(archive, after_the_size, present)? else {
        return broken;
    };
    if header_and_check.len() < FIXED_FIELDS {
        return broken;
    }
    Ok(Read::Header(Basic {
        header_and_check,
        after_the_size,
        size,
    }))
}

fn up_to_a_zero(bytes: &[u8]) -> Option<&[u8]> {
    bytes.get(..memchr(0, bytes)?)
}

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

pub fn read_as_the_reference_reads_it(
    archive: &Object<'_>,
    at: u64,
) -> Result<Read<Member>, InputError> {
    let basic = match basic_header_at(archive, at)? {
        Read::Header(basic) => basic,
        Read::EndOfTheArchive { ends_at } => return Ok(Read::EndOfTheArchive { ends_at }),
        Read::Broken { stopped_at } => return Ok(Read::Broken { stopped_at }),
    };
    let size = usize::try_from(basic.size).unwrap_or(0);
    let first_part = basic.first_part();
    let stopped_after = |bytes: usize| {
        Ok(Read::Broken {
            stopped_at: basic
                .after_the_size
                .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX)),
        })
    };
    if first_part < FIXED_FIELDS {
        return stopped_after(FIXED_FIELDS);
    }
    if first_part == size {
        return stopped_after(size.saturating_add(1));
    }
    let texts_and_one_byte_more = basic
        .header_and_check
        .get(first_part..size.saturating_add(1))
        .unwrap_or_default();
    let Some(name) = up_to_a_zero(texts_and_one_byte_more) else {
        return stopped_after(first_part);
    };
    let after_the_name = first_part.saturating_add(name.len()).saturating_add(1);
    if after_the_name > size {
        return stopped_after(after_the_name);
    }
    let comment = if after_the_name == size {
        &[]
    } else {
        match up_to_a_zero(
            basic
                .header_and_check
                .get(after_the_name..size.saturating_add(1))
                .unwrap_or_default(),
        ) {
            Some(comment) => comment,
            None => return stopped_after(after_the_name),
        }
    };
    let after_the_check = basic
        .after_the_size
        .saturating_add(u64::try_from(after_the_name).unwrap_or(u64::MAX))
        .saturating_add(length_of(comment))
        .saturating_add(1)
        .saturating_add(CHECK_BYTES);
    Ok(
        match extended_headers_from(archive, after_the_check, &mut |_| Ok(()))? {
            ExtendedHeaders::EndAt(data_at) => Read::Header(basic.member(name.to_vec(), data_at)),
            ExtendedHeaders::RunPastTheEnd { stopped_at } => Read::Broken { stopped_at },
        },
    )
}

pub fn read_as_the_format_states_it(
    archive: &Object<'_>,
    at: u64,
) -> Result<Read<Stated>, InputError> {
    let basic = match basic_header_at(archive, at)? {
        Read::Header(basic) => basic,
        Read::EndOfTheArchive { ends_at } => return Ok(Read::EndOfTheArchive { ends_at }),
        Read::Broken { stopped_at } => return Ok(Read::Broken { stopped_at }),
    };
    let broken = Ok(Read::Broken { stopped_at: at });
    let size = usize::try_from(basic.size).unwrap_or(0);
    let first_part = basic.first_part();
    let Some(header) = basic.header_and_check.get(..size) else {
        return broken;
    };
    let Some(name) = header
        .get(first_part..)
        .filter(|_| first_part >= FIXED_FIELDS)
        .and_then(up_to_a_zero)
    else {
        return broken;
    };
    let after_the_name = first_part.saturating_add(name.len()).saturating_add(1);
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Digested, basic.size)?;
    let check_holds = basic.check_holds();
    let comment = header.get(after_the_name..).unwrap_or_default();
    let comment_length = comment
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last.saturating_add(1));
    let comment = (comment_length > 0).then(|| ObjectWindow {
        offset: basic
            .after_the_size
            .saturating_add(u64::try_from(after_the_name).unwrap_or(u64::MAX)),
        length: u64::try_from(comment_length).unwrap_or(u64::MAX),
    });
    let extended_at = basic
        .after_the_size
        .saturating_add(basic.size)
        .saturating_add(CHECK_BYTES);
    let mut every_check_holds = check_holds;
    let extended = extended_headers_from(archive, extended_at, &mut |extended_header| {
        every_check_holds = every_check_holds && its_check_holds(archive, extended_header)?;
        Ok(())
    })?;
    let ExtendedHeaders::EndAt(data_at) = extended else {
        return broken;
    };
    let extended_length = data_at
        .saturating_sub(extended_at)
        .saturating_sub(SIZE_BYTES);
    Ok(Read::Header(Stated {
        member: basic.member(name.to_vec(), data_at),
        check_holds: every_check_holds,
        comment,
        extended: (extended_length > 0).then_some(ObjectWindow {
            offset: extended_at,
            length: extended_length,
        }),
    }))
}

pub fn an_archive_s_own_header_holds(archive: &Object<'_>, at: u64) -> Result<bool, InputError> {
    let Read::Header(basic) = basic_header_at(archive, at)? else {
        return Ok(false);
    };
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Digested, basic.size)?;
    Ok(basic.check_holds() && basic.member(Vec::new(), at).describes_an_archive())
}

enum ExtendedHeaders {
    EndAt(u64),
    RunPastTheEnd { stopped_at: u64 },
}

fn extended_headers_from(
    archive: &Object<'_>,
    first_at: u64,
    each: &mut dyn FnMut(ObjectWindow) -> Result<(), InputError>,
) -> Result<ExtendedHeaders, InputError> {
    let mut at = first_at;
    loop {
        archive
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_EXTENDED_HEADER)?;
        let Some(size) = read_within(archive, at, SIZE_BYTES)? else {
            return Ok(ExtendedHeaders::RunPastTheEnd { stopped_at: at });
        };
        let header = ObjectWindow {
            offset: at.saturating_add(SIZE_BYTES),
            length: u64::from(Fields::of(&size).u16_at(0)),
        };
        if header.length == 0 {
            return Ok(ExtendedHeaders::EndAt(header.offset));
        }
        each(header)?;
        at = header.end().saturating_add(CHECK_BYTES);
    }
}

fn its_check_holds(archive: &Object<'_>, extended: ObjectWindow) -> Result<bool, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_THE_CHECK_OF_AN_EXTENDED_HEADER)?;
    let Some(check) = read_within(archive, extended.end(), CHECK_BYTES)? else {
        return Ok(false);
    };
    Ok(crc_of(archive, extended)? == Fields::of(&check).u32_at(0))
}

pub struct HeaderFound {
    pub at: u64,
    pub describes_an_archive: bool,
}

pub fn first_header_that_holds_near(
    archive: &Object<'_>,
    from: u64,
) -> Result<Option<HeaderFound>, InputError> {
    let near = archive
        .length()
        .saturating_sub(from)
        .min(LONGEST_HEADER_AND_THE_NEXT_MARK);
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Searched, near)?;
    let Some(bytes) = read_within(archive, from, near)? else {
        return Ok(None);
    };
    for found in memmem::find_iter(&bytes, &MARK) {
        let at = from.saturating_add(u64::try_from(found).unwrap_or(u64::MAX));
        let Read::Header(basic) = basic_header_at(archive, at)? else {
            continue;
        };
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, basic.size)?;
        if basic.check_holds() {
            return Ok(Some(HeaderFound {
                at,
                describes_an_archive: basic.member(Vec::new(), at).describes_an_archive(),
            }));
        }
    }
    Ok(None)
}

pub fn a_header_without_its_size_stands_at(
    archive: &Object<'_>,
    at: u64,
) -> Result<bool, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_HEADER)?;
    let most = u64::from(LARGEST_BASIC_HEADER).saturating_add(CHECK_BYTES);
    let left = archive.length().saturating_sub(at).min(most);
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Searched, left)?;
    let Some(after) = read_within(archive, at, left)? else {
        return Ok(false);
    };
    let first_part = after.first().copied().map_or(0, usize::from);
    let end_of_the_second_text = memchr_iter(0, after.get(first_part..).unwrap_or_default()).nth(1);
    let Some(end) = end_of_the_second_text.filter(|_| first_part >= FIXED_FIELDS) else {
        return Ok(false);
    };
    let size = first_part.saturating_add(end).saturating_add(1);
    let (Some(header), Some(check)) = (
        after.get(..size),
        after.get(size..).and_then(|after| after.first_chunk::<4>()),
    ) else {
        return Ok(false);
    };
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Digested, length_of(header))?;
    let mut crc = Crc::new();
    crc.update(header);
    Ok(crc.sum() == u32::from_le_bytes(*check))
}

pub fn end_mark_ending_at(archive: &Object<'_>, end: u64) -> Result<Option<u64>, InputError> {
    let Some(at) = end.checked_sub(MARK_BYTES.saturating_add(SIZE_BYTES)) else {
        return Ok(None);
    };
    Ok(match basic_header_at(archive, at)? {
        Read::EndOfTheArchive { .. } => Some(at),
        Read::Header(_) | Read::Broken { .. } => None,
    })
}

pub fn archive_length_the_reference_measures(from: &Object<'_>) -> Result<Option<u64>, InputError> {
    let mut at = match read_as_the_reference_reads_it(from, 0)? {
        Read::Header(main) => main.data_at,
        Read::EndOfTheArchive { .. } | Read::Broken { .. } => return Ok(None),
    };
    let mut holds_a_member = false;
    loop {
        match read_as_the_reference_reads_it(from, at)? {
            Read::Header(member) => {
                holds_a_member = true;
                at = member.ends_at();
            }
            Read::EndOfTheArchive { ends_at }
            | Read::Broken {
                stopped_at: ends_at,
            } => {
                return Ok(holds_a_member.then_some(ends_at));
            }
        }
    }
}
