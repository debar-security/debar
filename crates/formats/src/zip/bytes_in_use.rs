use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AfterTheWindow, BytesInUse};
use crate::charged_list::ChargedList;
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::zip::directory::{
    CENTRAL_RECORD_LENGTH, CENTRAL_RECORD_MAGIC, Directory, END_RECORD_LENGTH, END_RECORD_MAGIC,
    LOCAL_HEADER_LENGTH, LOCAL_HEADER_MAGIC, MAGIC_LENGTH, SIZE_IN_A_ZIP64_FIELD,
    SIZES_IN_A_DATA_DESCRIPTOR, as_offset, central_record_length, charge_a_structure,
    charge_searched, directory_of, last_end_record, magic_at,
};

const DESCRIPTOR_MAGIC: &[u8] = b"PK\x07\x08";
const ZIP64_END_RECORD_MAGIC: &[u8] = b"PK\x06\x06";
const ZIP64_END_LOCATOR_MAGIC: &[u8] = b"PK\x06\x07";
const ZIP64_END_LOCATOR_LENGTH: u64 = 20;
const ZIP64_END_RECORD_LENGTH: u64 = 56;
const EXTRA_DATA_HEADER_LENGTH: u64 = 8;
const SIGNATURE_HEADER_LENGTH: u64 = 6;
const EXTRA_DATA_MAGIC: &[u8] = b"PK\x06\x08";
const SIGNATURE_MAGIC: &[u8] = b"PK\x05\x05";
const ONE_VOLUME_MAGIC: &[u8] = b"PK00";
const FIRST_LETTER_OF_EVERY_MAGIC: u8 = b'P';
const ZIP64_FIELD: u16 = 0x0001;
const SIGNING_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const SIGNING_BLOCK_FOOTER: u64 = 24;
const SIGNING_BLOCK_SIZE_FIELD: u64 = 8;
const LONGEST_DESCRIPTOR: u64 = 24;
const SEARCHED_AT_ONCE: u64 = 64 * 1024;

pub fn bytes_in_use(
    archive: &Object<'_>,
    accounts: &Accounts,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let end_record = last_end_record(archive)?;
    let end = end_record
        .as_ref()
        .map_or(archive.length(), |record| record.at);
    let directory = match &end_record {
        Some(record) => directory_of(archive, record)?,
        None => None,
    };
    let Some(listed) = sizes_listed(archive, directory.as_ref(), accounts)? else {
        return Ok(BytesInUse::NotLearnedForWantOfRoom);
    };
    let signing_block = match &directory {
        Some(directory) => signing_block_before(archive, directory.starts_at)?,
        None => None,
    };
    let mut at = 0u64;
    let mut in_use = |from: u64, to: u64| {
        let window = ObjectWindow {
            offset: from,
            length: to.min(end).saturating_sub(from),
        };
        if window.length == 0 {
            AfterTheWindow::GoOn
        } else {
            each(window)
        }
    };
    while at < end {
        charge_a_structure(archive)?;
        if let Some(block) = signing_block.filter(|block| block.offset == at) {
            at = block.end();
            continue;
        }
        let (from, to) = match structure_at(archive, directory.as_ref(), at)? {
            Some(Structure::NoContent { length }) => {
                at = at.saturating_add(length.max(1));
                continue;
            }
            Some(Structure::LocalHeader(header)) => {
                let data = at.saturating_add(header.length);
                let Some(size) = listed.size_at(at).or(header.size) else {
                    at = data;
                    continue;
                };
                let after = data.saturating_add(size);
                at = after.saturating_add(descriptor_at(archive, directory.as_ref(), after, size)?);
                (data, after)
            }
            None => {
                let from = at;
                at = next_structure(archive, directory.as_ref(), at.saturating_add(1), end)?;
                if let Some(block) = signing_block.filter(|block| block.offset > from) {
                    at = at.min(block.offset);
                }
                (from, at)
            }
        };
        if in_use(from, to) == AfterTheWindow::Stop {
            break;
        }
    }
    Ok(BytesInUse::Stated)
}

#[derive(Clone, Copy)]
struct ListedSize {
    local_header_at: u64,
    size: u64,
}

struct ListedSizes(ChargedList<ListedSize>);

impl ListedSizes {
    fn size_at(&self, local_header_at: u64) -> Option<u64> {
        let listed = self.0.as_slice();
        listed
            .binary_search_by_key(&local_header_at, |listed| listed.local_header_at)
            .ok()
            .and_then(|index| listed.get(index))
            .map(|listed| listed.size)
    }
}

fn sizes_listed(
    archive: &Object<'_>,
    directory: Option<&Directory>,
    accounts: &Accounts,
) -> Result<Option<ListedSizes>, InputError> {
    let mut sizes = ChargedList::within(accounts.memory());
    let Some(directory) = directory else {
        return Ok(Some(ListedSizes(sizes)));
    };
    let mut at = directory.starts_at;
    while let Some(fixed) = read_within(archive, at, CENTRAL_RECORD_LENGTH)?
        && fixed.starts_with(CENTRAL_RECORD_MAGIC)
    {
        let fields = Fields::of(&fixed);
        let size = fields.u32_at(20);
        let offset = fields.u32_at(42);
        if size != SIZE_IN_A_ZIP64_FIELD
            && offset != SIZE_IN_A_ZIP64_FIELD
            && !sizes.pushed(ListedSize {
                local_header_at: u64::from(offset).saturating_add(directory.offsets_are_short_by),
                size: u64::from(size),
            })
        {
            return Ok(None);
        }
        at = at.saturating_add(central_record_length(&fields));
    }
    let steps = u64::try_from(sizes.len()).unwrap_or(u64::MAX);
    let halvings = u64::from(steps.checked_ilog2().unwrap_or(0)).saturating_add(1);
    archive
        .work()
        .charge_within_the_budget(steps.saturating_mul(halvings))?;
    sizes.sort_by_key(|listed| listed.local_header_at);
    Ok(Some(ListedSizes(sizes)))
}

fn signing_block_before(
    archive: &Object<'_>,
    directory_at: u64,
) -> Result<Option<ObjectWindow>, InputError> {
    let Some(footer_at) = directory_at.checked_sub(SIGNING_BLOCK_FOOTER) else {
        return Ok(None);
    };
    let Some(footer) = read_within(archive, footer_at, SIGNING_BLOCK_FOOTER)? else {
        return Ok(None);
    };
    if !footer.ends_with(SIGNING_BLOCK_MAGIC) {
        return Ok(None);
    }
    let length = u64_at(&footer, 0).saturating_add(SIGNING_BLOCK_SIZE_FIELD);
    let Some(offset) = directory_at.checked_sub(length) else {
        return Ok(None);
    };
    let header = read_within(archive, offset, SIGNING_BLOCK_SIZE_FIELD)?;
    Ok(header
        .is_some_and(|header| u64_at(&header, 0) == u64_at(&footer, 0))
        .then_some(ObjectWindow { offset, length }))
}

enum Structure {
    LocalHeader(LocalHeader),
    NoContent { length: u64 },
}

struct LocalHeader {
    length: u64,
    size: Option<u64>,
}

fn structure_at(
    archive: &Object<'_>,
    directory: Option<&Directory>,
    at: u64,
) -> Result<Option<Structure>, InputError> {
    let Some(magic) = magic_at(archive, at)? else {
        return Ok(None);
    };
    let no_content = |length| Ok(Some(Structure::NoContent { length }));
    let read = |length| read_within(archive, at, length);
    match magic.as_slice() {
        LOCAL_HEADER_MAGIC => local_header_at(archive, at),
        CENTRAL_RECORD_MAGIC => match read(CENTRAL_RECORD_LENGTH)? {
            Some(fixed) if lists_a_member(archive, directory, at, &Fields::of(&fixed))? => {
                no_content(central_record_length(&Fields::of(&fixed)))
            }
            Some(_) | None => Ok(None),
        },
        END_RECORD_MAGIC => match read(END_RECORD_LENGTH)? {
            Some(fixed) => no_content(
                END_RECORD_LENGTH.saturating_add(u64::from(Fields::of(&fixed).u16_at(20))),
            ),
            None => Ok(None),
        },
        ZIP64_END_RECORD_MAGIC => no_content(ZIP64_END_RECORD_LENGTH),
        EXTRA_DATA_MAGIC => no_content(EXTRA_DATA_HEADER_LENGTH),
        SIGNATURE_MAGIC => no_content(SIGNATURE_HEADER_LENGTH),
        ZIP64_END_LOCATOR_MAGIC => no_content(ZIP64_END_LOCATOR_LENGTH),
        DESCRIPTOR_MAGIC if at == 0 => no_content(MAGIC_LENGTH),
        ONE_VOLUME_MAGIC => no_content(MAGIC_LENGTH),
        _ => Ok(None),
    }
}

fn lists_a_member(
    archive: &Object<'_>,
    directory: Option<&Directory>,
    at: u64,
    record: &Fields<'_>,
) -> Result<bool, InputError> {
    if directory.is_some_and(|directory| at >= directory.starts_at) {
        return Ok(true);
    }
    let listed_at = u64::from(record.u32_at(42));
    let short_by = directory.map_or(0, |directory| directory.offsets_are_short_by);
    for local_header_at in [listed_at, listed_at.saturating_add(short_by)] {
        if local_header_at < at
            && magic_at(archive, local_header_at)?.as_deref() == Some(LOCAL_HEADER_MAGIC)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn local_header_at(archive: &Object<'_>, at: u64) -> Result<Option<Structure>, InputError> {
    let Some(fixed) = read_within(archive, at, LOCAL_HEADER_LENGTH)? else {
        return Ok(None);
    };
    let fields = Fields::of(&fixed);
    let extra_at = at
        .saturating_add(LOCAL_HEADER_LENGTH)
        .saturating_add(u64::from(fields.u16_at(26)));
    let extra_length = u64::from(fields.u16_at(28));
    let end = extra_at.saturating_add(extra_length);
    if end > archive.length() {
        return Ok(None);
    }
    let size = fields.u32_at(18);
    let size = if size == SIZE_IN_A_ZIP64_FIELD {
        let extra = read_within(archive, extra_at, extra_length)?.unwrap_or_default();
        compressed_size_in_a_zip64_field(&extra)
    } else if fields.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0 && size == 0 {
        None
    } else {
        Some(u64::from(size))
    };
    Ok(Some(Structure::LocalHeader(LocalHeader {
        length: end.saturating_sub(at),
        size,
    })))
}

fn compressed_size_in_a_zip64_field(extra: &[u8]) -> Option<u64> {
    let mut rest = extra;
    while let Some((head, body)) = rest.split_at_checked(4) {
        let fields = Fields::of(head);
        let (field, after) = body.split_at_checked(usize::from(fields.u16_at(2)))?;
        if fields.u16_at(0) == ZIP64_FIELD {
            return (field.len() >= 16).then(|| u64_at(field, 8));
        }
        rest = after;
    }
    None
}

fn descriptor_at(
    archive: &Object<'_>,
    directory: Option<&Directory>,
    at: u64,
    size: u64,
) -> Result<u64, InputError> {
    let left = archive.length().saturating_sub(at).min(LONGEST_DESCRIPTOR);
    let Some(bytes) = read_within(archive, at, left)? else {
        return Ok(0);
    };
    let marked = bytes.starts_with(DESCRIPTOR_MAGIC);
    if !marked && structure_at(archive, directory, at)?.is_some() {
        return Ok(0);
    }
    let (sizes_at, before_the_sizes) = if marked { (8usize, 8u64) } else { (4, 4) };
    if (size == 0 && !marked) || u64::from(Fields::of(&bytes).u32_at(sizes_at)) != size {
        return Ok(0);
    }
    let in_four_bytes_each = before_the_sizes.saturating_add(8);
    let in_eight_bytes_each = before_the_sizes.saturating_add(16);
    if in_four_bytes_each > left {
        return Ok(0);
    }
    if u64_at(&bytes, sizes_at) == size
        && in_eight_bytes_each <= left
        && !a_structure_follows(archive, directory, at.saturating_add(in_four_bytes_each))?
        && a_structure_follows(archive, directory, at.saturating_add(in_eight_bytes_each))?
    {
        return Ok(in_eight_bytes_each);
    }
    Ok(in_four_bytes_each)
}

fn a_structure_follows(
    archive: &Object<'_>,
    directory: Option<&Directory>,
    at: u64,
) -> Result<bool, InputError> {
    Ok(at == archive.length() || structure_at(archive, directory, at)?.is_some())
}

fn next_structure(
    archive: &Object<'_>,
    directory: Option<&Directory>,
    from: u64,
    end: u64,
) -> Result<u64, InputError> {
    let mut at = from;
    while at < end {
        let searched = end.saturating_sub(at).min(SEARCHED_AT_ONCE);
        charge_searched(archive, searched)?;
        let Some(bytes) = read_within(archive, at, searched)? else {
            return Ok(end);
        };
        for index in memchr::memchr_iter(FIRST_LETTER_OF_EVERY_MAGIC, &bytes) {
            let found = at.saturating_add(as_offset(index));
            let may_be_one = bytes
                .get(index.saturating_add(1))
                .is_none_or(|second| *second == b'K');
            if may_be_one && structure_at(archive, directory, found)?.is_some() {
                return Ok(found);
            }
        }
        at = at.saturating_add(searched);
    }
    Ok(end)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut field = [0u8; 8];
    if let Some(found) = at.checked_add(8).and_then(|end| bytes.get(at..end)) {
        field.copy_from_slice(found);
    }
    u64::from_le_bytes(field)
}
