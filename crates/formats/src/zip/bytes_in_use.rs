use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AfterTheWindow, BytesInUse};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::zip::directories::{
    CENTRAL_RECORD_MAGIC, END_RECORD_LENGTH, END_RECORD_MAGIC, LOCAL_HEADER_LENGTH,
    LOCAL_HEADER_MAGIC, SIZE_IN_A_ZIP64_FIELD, SIZES_IN_A_DATA_DESCRIPTOR,
    ZIP64_END_LOCATOR_LENGTH, ZIP64_END_LOCATOR_MAGIC, ZIP64_END_RECORD_LENGTH,
    ZIP64_END_RECORD_MAGIC, as_offset, central_record_length, charge_a_structure, charge_searched,
};
use crate::zip::listed_sizes::{compressed_size_in_a_local_header, told_by_a_central_record};
use crate::zip::read_in_pieces::ReadInPieces;
use crate::zip::settlement::{Directory, end_of_the_archive};

const DESCRIPTOR_MAGIC: &[u8] = b"PK\x07\x08";
const EXTRA_DATA_MAGIC: &[u8] = b"PK\x06\x08";
const SIGNATURE_MAGIC: &[u8] = b"PK\x05\x05";
const ONE_VOLUME_MAGIC: &[u8] = b"PK00";
const START_OF_EVERY_MAGIC: &[u8] = b"PK";
const MAGIC_LENGTH: usize = 4;
const EXTRA_DATA_HEADER_LENGTH: u64 = 8;
const SIGNATURE_HEADER_LENGTH: u64 = 6;
const SPLIT_MARK_LENGTH: u64 = 4;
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
    let its_end = end_of_the_archive(archive)?;
    let end = its_end
        .as_ref()
        .map_or(archive.length(), |its_end| its_end.at);
    let directory = its_end.and_then(|its_end| its_end.directory);
    let Some(listed) = sizes_listed(archive, directory.as_ref(), accounts.memory())? else {
        return Ok(BytesInUse::NotLearnedForWantOfRoom);
    };
    let signing_block = match &directory {
        Some(directory) => signing_block_before(archive, directory.starts_at)?,
        None => None,
    };
    let walked = Walked {
        directory: directory.as_ref(),
        listed: &listed,
        signing_block,
        from: 0,
        end,
    };
    each_stretch_with_content(archive, &walked, &mut |_, window| each(window))?;
    Ok(BytesInUse::Stated)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeldBy {
    AMember,
    NoStructure,
}

struct Walked<'a> {
    directory: Option<&'a Directory>,
    listed: &'a ListedSizes,
    signing_block: Option<ObjectWindow>,
    from: u64,
    end: u64,
}

pub fn each_stretch_in_no_member(
    archive: &Object<'_>,
    directory: &Directory,
    from: u64,
    memory: &BoundedMemory,
    each: &dyn Fn(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let Some(listed) = sizes_listed(archive, Some(directory), memory)? else {
        return Ok(BytesInUse::NotLearnedForWantOfRoom);
    };
    let first = listed.0.as_slice().first();
    let walked = Walked {
        directory: Some(directory),
        listed: &listed,
        signing_block: signing_block_before(archive, directory.starts_at)?,
        from: first.map_or(directory.starts_at, |first| first.local_header_at.max(from)),
        end: directory.starts_at,
    };
    each_stretch_with_content(archive, &walked, &mut |held_by, window| match held_by {
        HeldBy::AMember => AfterTheWindow::GoOn,
        HeldBy::NoStructure => each(window),
    })?;
    Ok(BytesInUse::Stated)
}

fn each_stretch_with_content(
    archive: &Object<'_>,
    walked: &Walked<'_>,
    each: &mut dyn FnMut(HeldBy, ObjectWindow) -> AfterTheWindow,
) -> Result<(), InputError> {
    let Walked {
        directory,
        listed,
        signing_block,
        from,
        end,
    } = *walked;
    let mut walk = Walk {
        archive,
        directory,
        headers: ReadInPieces::of(archive),
    };
    let mut at = from;
    let mut in_use = |held_by: HeldBy, from: u64, to: u64| {
        let window = ObjectWindow {
            offset: from,
            length: to.min(end).saturating_sub(from),
        };
        if window.length == 0 {
            AfterTheWindow::GoOn
        } else {
            each(held_by, window)
        }
    };
    while at < end {
        charge_a_structure(archive)?;
        if let Some(block) = signing_block.filter(|block| block.offset == at) {
            at = block.end();
            continue;
        }
        let (held_by, from, to) = match walk.structure_at(at)? {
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
                at = after.saturating_add(walk.descriptor_at(after, size)?);
                (HeldBy::AMember, data, after)
            }
            None => {
                let from = at;
                at = walk.next_structure(at.saturating_add(1), end)?;
                if let Some(block) = signing_block.filter(|block| block.offset > from) {
                    at = at.min(block.offset);
                }
                (HeldBy::NoStructure, from, at)
            }
        };
        if in_use(held_by, from, to) == AfterTheWindow::Stop {
            break;
        }
    }
    Ok(())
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
    memory: &BoundedMemory,
) -> Result<Option<ListedSizes>, InputError> {
    let mut sizes = ChargedList::within(memory);
    if let Some(directory) = directory {
        let mut records = ReadInPieces::of(archive);
        let mut at = directory.starts_at;
        while let Some(fixed) = records.read::<46>(at)?
            && fixed.starts_with(CENTRAL_RECORD_MAGIC)
        {
            charge_a_structure(archive)?;
            let fields = Fields::of(&fixed);
            let told = told_by_a_central_record(archive, at, &fields)?;
            at = at.saturating_add(central_record_length(&fields));
            let Some((told_sizes, told_at)) = told.sizes.zip(told.local_header_at) else {
                continue;
            };
            if let Some(local_header_at) = directory.place_of(told_at)
                && !sizes.pushed(ListedSize {
                    local_header_at,
                    size: told_sizes.compressed,
                })
            {
                return Ok(None);
            }
        }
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
    let length = Fields::of(&footer)
        .u64_at(0)
        .saturating_add(SIGNING_BLOCK_SIZE_FIELD);
    let Some(offset) = directory_at.checked_sub(length) else {
        return Ok(None);
    };
    let header = read_within(archive, offset, SIGNING_BLOCK_SIZE_FIELD)?;
    Ok(header
        .is_some_and(|header| Fields::of(&header).u64_at(0) == Fields::of(&footer).u64_at(0))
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

struct Walk<'a, 'o> {
    archive: &'a Object<'o>,
    directory: Option<&'a Directory>,
    headers: ReadInPieces<'a, 'o>,
}

impl Walk<'_, '_> {
    fn structure_at(&mut self, at: u64) -> Result<Option<Structure>, InputError> {
        let Some(magic) = self.headers.read::<MAGIC_LENGTH>(at)? else {
            return Ok(None);
        };
        let no_content = |length| Ok(Some(Structure::NoContent { length }));
        match magic.as_slice() {
            LOCAL_HEADER_MAGIC => self.local_header_at(at),
            CENTRAL_RECORD_MAGIC => self.central_record_at(at),
            END_RECORD_MAGIC => match self.headers.read::<22>(at)? {
                Some(fixed) => no_content(
                    END_RECORD_LENGTH.saturating_add(u64::from(Fields::of(&fixed).u16_at(20))),
                ),
                None => Ok(None),
            },
            ZIP64_END_RECORD_MAGIC => no_content(ZIP64_END_RECORD_LENGTH),
            ZIP64_END_LOCATOR_MAGIC => no_content(ZIP64_END_LOCATOR_LENGTH),
            EXTRA_DATA_MAGIC => no_content(EXTRA_DATA_HEADER_LENGTH),
            SIGNATURE_MAGIC => no_content(SIGNATURE_HEADER_LENGTH),
            DESCRIPTOR_MAGIC if at == 0 => no_content(SPLIT_MARK_LENGTH),
            ONE_VOLUME_MAGIC => no_content(SPLIT_MARK_LENGTH),
            _ => Ok(None),
        }
    }

    fn central_record_at(&mut self, at: u64) -> Result<Option<Structure>, InputError> {
        let Some(fixed) = self.headers.read::<46>(at)? else {
            return Ok(None);
        };
        let record = Fields::of(&fixed);
        Ok(self
            .lists_a_member(at, u64::from(record.u32_at(42)))?
            .then(|| Structure::NoContent {
                length: central_record_length(&record),
            }))
    }

    fn lists_a_member(&self, at: u64, listed_at: u64) -> Result<bool, InputError> {
        if self
            .directory
            .is_some_and(|directory| at >= directory.starts_at)
        {
            return Ok(true);
        }
        let as_the_directory_places_it = self
            .directory
            .and_then(|directory| directory.place_of(listed_at));
        for local_header_at in std::iter::once(listed_at).chain(as_the_directory_places_it) {
            let magic = read_within(self.archive, local_header_at, LOCAL_HEADER_MAGIC.length())?;
            if local_header_at < at && magic.as_deref() == Some(LOCAL_HEADER_MAGIC) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn local_header_at(&mut self, at: u64) -> Result<Option<Structure>, InputError> {
        let Some(fixed) = self.headers.read::<30>(at)? else {
            return Ok(None);
        };
        let fields = Fields::of(&fixed);
        let extra_at = at
            .saturating_add(LOCAL_HEADER_LENGTH)
            .saturating_add(u64::from(fields.u16_at(26)));
        let extra_length = u64::from(fields.u16_at(28));
        let end = extra_at.saturating_add(extra_length);
        if end > self.archive.length() {
            return Ok(None);
        }
        let size = fields.u32_at(18);
        let size = if size == SIZE_IN_A_ZIP64_FIELD {
            let extra = read_within(self.archive, extra_at, extra_length)?.unwrap_or_default();
            compressed_size_in_a_local_header(&extra)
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

    fn descriptor_at(&mut self, at: u64, size: u64) -> Result<u64, InputError> {
        let left = self
            .archive
            .length()
            .saturating_sub(at)
            .min(LONGEST_DESCRIPTOR);
        let Some(bytes) = read_within(self.archive, at, left)? else {
            return Ok(0);
        };
        let marked = bytes.starts_with(DESCRIPTOR_MAGIC);
        if !marked && self.structure_at(at)?.is_some() {
            return Ok(0);
        }
        let (sizes_at, before_the_sizes) = if marked { (8usize, 8u64) } else { (4, 4) };
        let fields = Fields::of(&bytes);
        if (size == 0 && !marked) || u64::from(fields.u32_at(sizes_at)) != size {
            return Ok(0);
        }
        let in_four_bytes_each = before_the_sizes.saturating_add(8);
        let in_eight_bytes_each = before_the_sizes.saturating_add(16);
        if in_four_bytes_each > left {
            return Ok(0);
        }
        if fields.u64_at(sizes_at) == size
            && in_eight_bytes_each <= left
            && !self.a_structure_follows(at.saturating_add(in_four_bytes_each))?
            && self.a_structure_follows(at.saturating_add(in_eight_bytes_each))?
        {
            return Ok(in_eight_bytes_each);
        }
        Ok(in_four_bytes_each)
    }

    fn a_structure_follows(&mut self, at: u64) -> Result<bool, InputError> {
        Ok(at == self.archive.length() || self.structure_at(at)?.is_some())
    }

    fn next_structure(&mut self, from: u64, end: u64) -> Result<u64, InputError> {
        let past_a_magics_start = as_offset(MAGIC_LENGTH).saturating_sub(1);
        let mut at = from;
        while at < end {
            let searched = end.saturating_sub(at).min(SEARCHED_AT_ONCE);
            charge_searched(self.archive, searched)?;
            let read = searched
                .saturating_add(past_a_magics_start)
                .min(self.archive.length().saturating_sub(at));
            let Some(bytes) = read_within(self.archive, at, read)? else {
                return Ok(end);
            };
            for (index, start) in bytes.array_windows().enumerate() {
                if !start.starts_with(START_OF_EVERY_MAGIC)
                    || !MAGICS_BETWEEN_MEMBERS.contains(start)
                {
                    continue;
                }
                if as_offset(index) >= searched {
                    break;
                }
                charge_a_structure(self.archive)?;
                let found = at.saturating_add(as_offset(index));
                if self.structure_at(found)?.is_some() {
                    return Ok(found);
                }
            }
            at = at.saturating_add(searched);
        }
        Ok(end)
    }
}

const MAGICS_BETWEEN_MEMBERS: [[u8; MAGIC_LENGTH]; 8] = [
    whole_magic(LOCAL_HEADER_MAGIC),
    whole_magic(CENTRAL_RECORD_MAGIC),
    whole_magic(END_RECORD_MAGIC),
    whole_magic(ZIP64_END_RECORD_MAGIC),
    whole_magic(ZIP64_END_LOCATOR_MAGIC),
    whole_magic(EXTRA_DATA_MAGIC),
    whole_magic(SIGNATURE_MAGIC),
    whole_magic(ONE_VOLUME_MAGIC),
];

const fn whole_magic(magic: &[u8]) -> [u8; MAGIC_LENGTH] {
    match magic.first_chunk() {
        Some(whole) => *whole,
        None => [0; MAGIC_LENGTH],
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::held_bytes::BoundedMemory;

    fn units_to_walk(bytes: Vec<u8>) -> u64 {
        let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::unlimited());
        let object = Object::held(bytes, accounts.work().clone());
        bytes_in_use(&object, &accounts, &mut |_| AfterTheWindow::GoOn).unwrap();
        accounts.work().spent()
    }

    fn units_each(shape: impl Fn(usize) -> Vec<u8>) -> u64 {
        let more = units_to_walk(shape(2_000)) - units_to_walk(shape(1_000));
        more / 1_000
    }

    fn ending_in_a_directory_of(records: usize) -> Vec<u8> {
        let record = [CENTRAL_RECORD_MAGIC, &[0; 42]].concat();
        let directory = record.repeat(records);
        let length = u32::try_from(directory.len()).unwrap().to_le_bytes();
        [
            b"bytes",
            directory.as_slice(),
            END_RECORD_MAGIC,
            &[0; 8],
            &length,
            &5u32.to_le_bytes(),
            &[0; 2],
        ]
        .concat()
    }

    #[test]
    fn each_step_of_the_walk_is_charged_about_what_it_costs() {
        let a_structure = units_each(|count| ONE_VOLUME_MAGIC.repeat(count));
        let a_kibibyte_searched = units_each(|count| vec![b'x'; count * 1024]);
        let a_mark_with_no_header =
            units_each(|count| [LOCAL_HEADER_MAGIC, &[0xff; 28]].concat().repeat(count));
        let a_listed_member = units_each(ending_in_a_directory_of);
        let charged = [
            (a_structure, 40..=80),
            (a_kibibyte_searched, 5..=20),
            (a_mark_with_no_header, 40..=80),
            (a_listed_member, 80..=160),
        ];
        for (units, about) in charged {
            assert!(about.contains(&units), "{units} units, not {about:?}");
        }
    }

    #[test]
    fn a_magic_is_found_wherever_it_lies_in_a_window_of_the_search() {
        for before in 65_530..65_541 {
            let bytes = [&vec![b'x'; before][..], ONE_VOLUME_MAGIC, b"end"].concat();
            let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::unlimited());
            let object = Object::held(bytes, WorkMeter::unlimited());
            let mut windows = Vec::new();
            bytes_in_use(&object, &accounts, &mut |window| {
                windows.push((window.offset, window.length));
                AfterTheWindow::GoOn
            })
            .unwrap();
            let before = u64::try_from(before).unwrap();
            assert_eq!(windows, [(0, before), (before + 4, 3)]);
        }
    }
}
