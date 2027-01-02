use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::zip::directories::{
    CENTRAL_RECORD_LENGTH, CENTRAL_RECORD_MAGIC, END_RECORD_LENGTH, EndRecord,
    SIZE_IN_A_ZIP64_FIELD, charge_searched, the_end_record_the_reference_reads,
};
use crate::zip::headers::{ENCRYPTED, LOCAL_HEADER_LENGTH, LOCAL_HEADER_MAGIC};
use crate::zip::listed_passwords::members_opened::OpenedMember;
use crate::zip::listed_passwords::readings::{
    DATA_DESCRIPTOR_MAGIC, ReadOneWay, SIZES_IN_A_DATA_DESCRIPTOR, is_traditional,
    told_with_nothing_there,
};
use crate::zip::read_in_pieces::ReadInPieces;

const MOST_ENTRIES_IN_TWO_BYTES: u16 = 0xffff;
const LENGTH_OF_A_MARK: u64 = 4;
const MARKS: [[u8; 2]; 8] = [
    [1, 2],
    [3, 4],
    [5, 5],
    [5, 6],
    [6, 6],
    [6, 7],
    [6, 8],
    [7, 8],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Listed {
    header_at: u64,
    record_at: u64,
}

pub fn holds_only(
    archive: &Object<'_>,
    opened: &[OpenedMember],
    memory: &BoundedMemory,
) -> Result<bool, InputError> {
    let Some(end) = the_end_record_the_reference_reads(archive)? else {
        { eprintln!("DBG 1"); return Ok(false); }
    };
    let directory_at = u64::from(end.directory_said_to_start_at);
    if !stands_alone_at_the_end(&end, archive.length()) {
        { eprintln!("DBG 2"); return Ok(false); }
    }
    let mut listed = ChargedList::within(memory);
    if !each_is_listed_once(archive, &end, &mut listed)? {
        { eprintln!("DBG 3"); return Ok(false); }
    }
    listed.sort_unstable();
    let mut form = PlainForm {
        archive,
        headers: ReadInPieces::of(archive),
        records: ReadInPieces::of(archive),
        opened,
    };
    let mut at = 0;
    for member in listed.as_slice() {
        if member.header_at != at {
            { eprintln!("DBG 4"); return Ok(false); }
        }
        match form.end_of_a_member_both_tell_of_alike(*member)? {
            Some(end) => at = end,
            None => return Ok(false),
        }
    }
    Ok(at == directory_at
        && form.holds_no_mark(end.at.saturating_add(LENGTH_OF_A_MARK), archive.length())?)
}

fn stands_alone_at_the_end(end: &EndRecord, length: u64) -> bool {
    end.volume == 0
        && end.lists == end.lists_in_this_volume
        && end.lists != MOST_ENTRIES_IN_TWO_BYTES
        && end.directory_said_to_start_at != SIZE_IN_A_ZIP64_FIELD
        && end.directory_length != SIZE_IN_A_ZIP64_FIELD
        && u64::from(end.directory_said_to_start_at).saturating_add(u64::from(end.directory_length))
            == end.at
        && end
            .at
            .saturating_add(END_RECORD_LENGTH)
            .saturating_add(end.comment_length)
            == length
}

fn each_is_listed_once(
    archive: &Object<'_>,
    end: &EndRecord,
    listed: &mut ChargedList<Listed>,
) -> Result<bool, InputError> {
    let mut records = ReadInPieces::of(archive);
    let mut record_at = u64::from(end.directory_said_to_start_at);
    for _ in 0..end.lists {
        let Some(record) = records.held(record_at, CENTRAL_RECORD_LENGTH)? else {
            { eprintln!("DBG 5"); return Ok(false); }
        };
        if !record.starts_with(CENTRAL_RECORD_MAGIC) {
            { eprintln!("DBG 6"); return Ok(false); }
        }
        let record = Fields::of(record);
        let header_at = record.u32_at(42);
        let length = [28, 30, 32]
            .map(|field| u64::from(record.u16_at(field)))
            .iter()
            .sum::<u64>()
            .saturating_add(CENTRAL_RECORD_LENGTH);
        let starts_in_this_volume = record.u16_at(34) == 0;
        if !starts_in_this_volume
            || header_at == SIZE_IN_A_ZIP64_FIELD
            || !listed.pushed(Listed {
                header_at: u64::from(header_at),
                record_at,
            })
        {
            { eprintln!("DBG 7"); return Ok(false); }
        }
        record_at = record_at.saturating_add(length);
    }
    Ok(record_at == end.at)
}

struct PlainForm<'a, 'o> {
    archive: &'a Object<'o>,
    headers: ReadInPieces<'a, 'o>,
    records: ReadInPieces<'a, 'o>,
    opened: &'a [OpenedMember],
}

struct ToldInTheDirectory {
    flags: u16,
    method: u16,
    modified_at: u32,
    check: u32,
    packed: u32,
    real: u32,
    name_length: u16,
    beside_the_name: u64,
}

impl ToldInTheDirectory {
    fn of(record: &Fields<'_>) -> Self {
        Self {
            flags: record.u16_at(8),
            method: record.u16_at(10),
            modified_at: record.u32_at(12),
            check: record.u32_at(16),
            packed: record.u32_at(20),
            real: record.u32_at(24),
            name_length: record.u16_at(28),
            beside_the_name: u64::from(record.u16_at(30))
                .saturating_add(u64::from(record.u16_at(32))),
        }
    }

    fn is_told_alike_by(&self, header: &Fields<'_>) -> bool {
        let follows_the_data = self.flags & SIZES_IN_A_DATA_DESCRIPTOR != 0;
        let check = header.u32_at(14);
        let sizes = [(18, self.packed), (22, self.real)];
        header.u16_at(6) == self.flags
            && header.u16_at(8) == self.method
            && header.u32_at(10) == self.modified_at
            && header.u16_at(26) == self.name_length
            && (check == self.check
                || follows_the_data && told_with_nothing_there(header).contains(&check))
            && sizes.iter().all(|(field, told)| {
                let size = header.u32_at(*field);
                size == *told || follows_the_data && size == 0
            })
    }
}

impl PlainForm<'_, '_> {
    fn end_of_a_member_both_tell_of_alike(
        &mut self,
        member: Listed,
    ) -> Result<Option<u64>, InputError> {
        let Some(record) = self
            .records
            .held(member.record_at, CENTRAL_RECORD_LENGTH)?
            .map(|record| ToldInTheDirectory::of(&Fields::of(record)))
        else {
            { eprintln!("DBG 8"); return Ok(None); }
        };
        let Some(header) = self.headers.held(member.header_at, LOCAL_HEADER_LENGTH)? else {
            { eprintln!("DBG 9"); return Ok(None); }
        };
        let is_a_header = header.starts_with(&LOCAL_HEADER_MAGIC);
        let header = Fields::of(header);
        let is_told_alike = is_a_header
            && record.is_told_alike_by(&header)
            && ![record.packed, record.real].contains(&SIZE_IN_A_ZIP64_FIELD);
        let extra_length = u64::from(header.u16_at(28));
        if !is_told_alike {
            { eprintln!("DBG 10"); return Ok(None); }
        }
        let name_length = u64::from(record.name_length);
        let names_at = [
            member.header_at.saturating_add(LOCAL_HEADER_LENGTH),
            member.record_at.saturating_add(CENTRAL_RECORD_LENGTH),
        ];
        charge_searched(self.archive, name_length)?;
        let [in_the_header, in_the_record] = names_at;
        if self.headers.held(in_the_header, name_length)?
            != self.records.held(in_the_record, name_length)?
        {
            { eprintln!("DBG 11"); return Ok(None); }
        }
        let data_at = in_the_header
            .saturating_add(name_length)
            .saturating_add(extra_length);
        let packed = u64::from(record.packed);
        if record.flags & ENCRYPTED != 0 && !self.was_opened(&record, data_at) {
            { eprintln!("DBG 12"); return Ok(None); }
        }
        let data_ends_at = data_at.saturating_add(packed);
        let Some(behind) = self.what_follows_the_data(&record, data_ends_at)? else {
            { eprintln!("DBG 13"); return Ok(None); }
        };
        let record_ends_at = in_the_record
            .saturating_add(name_length)
            .saturating_add(record.beside_the_name);
        eprintln!("DBG opened {:?} {:?}", self.opened, member);
        let holds_no_other_mark = self
            .holds_no_mark(member.header_at.saturating_add(LENGTH_OF_A_MARK), data_at)?
            && self.holds_no_mark(behind.start, behind.end)?
            && self.holds_no_mark_in_the_directory(
                member.record_at.saturating_add(LENGTH_OF_A_MARK),
                record_ends_at,
            )?;
        eprintln!("DBG {holds_no_other_mark}");
        Ok(holds_no_other_mark.then_some(behind.end))
    }

    fn was_opened(&self, record: &ToldInTheDirectory, data_at: u64) -> bool {
        let (packed, real) = (u64::from(record.packed), u64::from(record.real));
        if packed == 0 && real == 0 {
            return record.check == 0;
        }
        is_traditional(record.flags)
            && ReadOneWay::of(data_at, packed, record.method, record.flags, real).is_some_and(
                |read| {
                    self.opened
                        .binary_search(&OpenedMember {
                            read,
                            check: record.check,
                            length: real,
                        })
                        .is_ok()
                },
            )
    }

    fn what_follows_the_data(
        &mut self,
        record: &ToldInTheDirectory,
        data_ends_at: u64,
    ) -> Result<Option<Range<u64>>, InputError> {
        if record.flags & SIZES_IN_A_DATA_DESCRIPTOR == 0 {
            return Ok(Some(data_ends_at..data_ends_at));
        }
        let [check, packed, real] =
            [record.check, record.packed, record.real].map(u32::to_le_bytes);
        let unmarked = [check, packed, real].concat();
        let marked = [DATA_DESCRIPTOR_MAGIC.as_slice(), &unmarked].concat();
        for (told, mark_length) in [(marked, LENGTH_OF_A_MARK), (unmarked, 0)] {
            let length = told.as_slice().length();
            if self.headers.held(data_ends_at, length)? == Some(told.as_slice()) {
                return Ok(Some(
                    data_ends_at.saturating_add(mark_length)..data_ends_at.saturating_add(length),
                ));
            }
        }
        Ok(None)
    }

    fn holds_no_mark(&mut self, from: u64, to: u64) -> Result<bool, InputError> {
        holds_no_mark(&mut self.headers, self.archive, from, to)
    }

    fn holds_no_mark_in_the_directory(&mut self, from: u64, to: u64) -> Result<bool, InputError> {
        holds_no_mark(&mut self.records, self.archive, from, to)
    }
}

fn holds_no_mark(
    read: &mut ReadInPieces<'_, '_>,
    archive: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<bool, InputError> {
    if from >= to {
        return Ok(true);
    }
    let up_to = to
        .saturating_add(LENGTH_OF_A_MARK)
        .saturating_sub(1)
        .min(archive.length());
    let length = up_to.saturating_sub(from);
    charge_searched(archive, length)?;
    let Some(bytes) = read.held(from, length)? else {
        { eprintln!("DBG 14"); return Ok(false); }
    };
    Ok(!memchr::memmem::find_iter(bytes, b"PK").any(|at| {
        bytes
            .get(at..)
            .and_then(|bytes| bytes.first_chunk::<4>())
            .is_some_and(|[_, _, third, fourth]| MARKS.contains(&[*third, *fourth]))
    }))
}
