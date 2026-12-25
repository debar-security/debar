use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::{
    ListedMember, MembersReadInside, ObjectWindow, Settled, ToldByItsListing, ToldInSeveralWays,
};
use crate::object::Object;
use crate::zip::directories::{
    CENTRAL_RECORD_LENGTH, CENTRAL_RECORD_MAGIC, END_RECORD_LENGTH, END_RECORD_MAGIC, EndRecord,
    LOCAL_HEADER_LENGTH, LOCAL_HEADER_MAGIC, SIZE_IN_A_ZIP64_FIELD, SIZES_IN_A_DATA_DESCRIPTOR,
    central_record_length, charge_a_structure, holds_the_magic, last_end_record,
};
use crate::zip::headers::{DeclaredSizes, alike_but_for_separators, holds_nothing_as_told};
use crate::zip::listed_sizes::told_by_a_central_record;
use crate::zip::marks::MarksOf;
use crate::zip::read_in_pieces::ReadInPieces;
use crate::zip::zip64_records::{COUNT_IN_A_ZIP64_RECORD, Zip64Records};

const ENCRYPTED: u16 = 0x0001;
const STORED: u16 = 0;
const SIGNATURE_MAGIC: &[u8] = b"PK\x05\x05";
const SIGNATURE_HEADER_LENGTH: u64 = 6;
const START_OF_EVERY_MAGIC: &[u8] = b"PK";
const START_OF_A_SPREADSHEET: &[u8] = b"\x09\x08\x10\x00";
const SPREADSHEET_RECORD_HEADER_LENGTH: u64 = 4;
const BYTES_BEFORE_WHAT_A_SPREADSHEET_RECORD_CONTINUES: u64 = 16;
const CONTINUED_IN_EACH_SPREADSHEET_RECORD: u64 = 8208;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HowRead {
    AsItsLocalHeaderTells,
    As { sizes: DeclaredSizes, method: u16 },
    NamedAsLeftOut,
}

pub trait MembersRead {
    fn first_from(&self, at: u64) -> Option<(u64, HowRead)>;

    fn last_up_to(&self, at: u64) -> Option<(u64, HowRead)>;

    fn is_the_archives_own_module(&self) -> bool;

    fn scanned_apart(&self, at: u64) -> bool;

    fn part_waiting_with(&self, at: u64) -> Option<ObjectWindow>;
}

impl MembersRead for MembersReadInside<'_> {
    fn first_from(&self, at: u64) -> Option<(u64, HowRead)> {
        let next = |found: &[u64]| {
            found
                .get(found.partition_point(|found| *found < at))
                .copied()
        };
        let opened = next(self.opened_at).map(|at| (at, HowRead::AsItsLocalHeaderTells));
        let left_out = next(self.left_out_by_name_at).map(|at| (at, HowRead::NamedAsLeftOut));
        opened.into_iter().chain(left_out).min_by_key(|(at, _)| *at)
    }

    fn last_up_to(&self, at: u64) -> Option<(u64, HowRead)> {
        let after = self.opened_at.partition_point(|opened| *opened <= at);
        let opened = self.opened_at.get(after.checked_sub(1)?)?;
        Some((*opened, HowRead::AsItsLocalHeaderTells))
    }

    fn is_the_archives_own_module(&self) -> bool {
        false
    }

    fn scanned_apart(&self, at: u64) -> bool {
        (self.scanned_apart)(at)
    }

    fn part_waiting_with(&self, at: u64) -> Option<ObjectWindow> {
        (self.part_waiting_with)(at)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directory {
    pub starts_at: u64,
    said_to_start_at: u64,
}

impl Directory {
    pub fn place_of(&self, listed_at: u64) -> Option<u64> {
        listed_at
            .checked_add(self.starts_at)?
            .checked_sub(self.said_to_start_at)
    }

    fn is_moved_as_the_records_of_a_spreadsheet_move_one(&self, place: u64, found_at: u64) -> bool {
        let most_records =
            (self.said_to_start_at / CONTINUED_IN_EACH_SPREADSHEET_RECORD).saturating_add(1);
        !self.is_where_it_is_said_to_be()
            && place.checked_sub(found_at).is_some_and(|moved| {
                moved.is_multiple_of(SPREADSHEET_RECORD_HEADER_LENGTH)
                    && moved
                        <= most_records
                            .saturating_mul(BYTES_BEFORE_WHAT_A_SPREADSHEET_RECORD_CONTINUES)
            })
    }

    const fn is_where_it_is_said_to_be(&self) -> bool {
        self.starts_at == self.said_to_start_at
    }
}

struct Statement {
    end_record: EndRecord,
    zip64: Zip64Records,
    lists_nothing: bool,
    leads_to: LeadsTo,
}

enum LeadsTo {
    NoDirectory,
    OneDirectory { directory: Directory, ends_at: u64 },
    Several(Vec<Directory>),
}

impl Statement {
    fn of(archive: &Object<'_>, end_record: EndRecord) -> Result<Self, InputError> {
        charge_a_structure(archive)?;
        let zip64 = Zip64Records::before(archive, end_record.at)?;
        let wide = &zip64.found;
        let told_in_four_bytes =
            |value: u32| (value != SIZE_IN_A_ZIP64_FIELD || wide.is_empty()).then_some(value);
        let mut starts: Vec<u64> = told_in_four_bytes(end_record.directory_said_to_start_at)
            .map(u64::from)
            .into_iter()
            .chain(wide.iter().map(|wide| wide.directory_said_to_start_at))
            .collect();
        starts.dedup();
        let mut lengths: Vec<u64> = told_in_four_bytes(end_record.directory_length)
            .map(u64::from)
            .into_iter()
            .chain(wide.iter().map(|wide| wide.directory_length))
            .collect();
        lengths.dedup();
        let ends = || {
            wide.iter()
                .map(|wide| wide.at)
                .chain(std::iter::once(end_record.at))
        };
        let mut directories: Vec<Directory> = Vec::new();
        let mut found = |directory: Directory| -> Result<(), InputError> {
            if !directories.contains(&directory)
                && holds_the_magic(archive, directory.starts_at, CENTRAL_RECORD_MAGIC)?
            {
                directories.push(directory);
            }
            Ok(())
        };
        for start in &starts {
            found(Directory {
                starts_at: *start,
                said_to_start_at: *start,
            })?;
            for starts_at in lengths
                .iter()
                .flat_map(|length| ends().filter_map(|end| end.checked_sub(*length)))
            {
                found(Directory {
                    starts_at,
                    said_to_start_at: *start,
                })?;
            }
        }
        let ends_at = ends().next().unwrap_or(end_record.at);
        let counts_agree =
            end_record.volume > 0 || end_record.lists_in_this_volume == end_record.lists;
        let lists_nothing = zip64.and_the_end_record_list_nothing(&end_record);
        let tells_of_one_in_zip64_records = !lists_nothing && zip64.hold_a_field_of(&end_record);
        let leads_to = match (
            directories.as_slice(),
            starts.as_slice(),
            lengths.as_slice(),
        ) {
            ([], _, _) if !tells_of_one_in_zip64_records => LeadsTo::NoDirectory,
            ([directory], [_], [length])
                if counts_agree
                    && zip64.are_sound
                    && directory.starts_at.checked_add(*length) == Some(ends_at) =>
            {
                LeadsTo::OneDirectory {
                    directory: *directory,
                    ends_at,
                }
            }
            _ => LeadsTo::Several(directories),
        };
        Ok(Self {
            end_record,
            zip64,
            lists_nothing,
            leads_to,
        })
    }

    fn lists_as_many_as(&self, counted: u64) -> bool {
        let in_two_bytes = self.end_record.lists;
        let told_elsewhere =
            in_two_bytes == COUNT_IN_A_ZIP64_RECORD && !self.zip64.found.is_empty();
        (told_elsewhere || u64::from(in_two_bytes) == counted & u64::from(u16::MAX))
            && self.zip64.found.iter().all(|wide| wide.lists == counted)
    }

    fn leaves_room_for_its_directory(&self) -> bool {
        !self.zip64.found.is_empty()
            || u64::from(self.end_record.directory_length) <= self.end_record.at
    }

    fn is_read_alike_from_either_end(&self, archive: &Object<'_>) -> bool {
        matches!(
            self.leads_to,
            LeadsTo::OneDirectory { directory, .. } if directory.is_where_it_is_said_to_be()
        ) && self.end_record.ends_at() == archive.length()
    }
}

pub struct EndOfTheArchive {
    pub at: u64,
    pub directory: Option<Directory>,
}

pub fn end_of_the_archive(archive: &Object<'_>) -> Result<Option<EndOfTheArchive>, InputError> {
    let Some(end_record) = last_end_record(archive)? else {
        return Ok(None);
    };
    let directory = match Statement::of(archive, end_record)?.leads_to {
        LeadsTo::OneDirectory { directory, .. } => Some(directory),
        LeadsTo::NoDirectory | LeadsTo::Several(_) => None,
    };
    Ok(Some(EndOfTheArchive {
        at: end_record.at,
        directory,
    }))
}

pub fn settled(
    archive: &Object<'_>,
    read: &dyn MembersRead,
    told_in_several_ways: ToldInSeveralWays,
    not_read: &mut dyn FnMut(ListedMember),
) -> Result<Settled, InputError> {
    Settling {
        archive,
        read,
        told_in_several_ways,
        not_read,
        end_records: MarksOf::of(archive, END_RECORD_MAGIC),
        records: ReadInPieces::of(archive),
        headers: ReadInPieces::of(archive),
        last_statement_at: 0,
    }
    .settled()
}

struct Settling<'a, 'o> {
    archive: &'a Object<'o>,
    read: &'a dyn MembersRead,
    told_in_several_ways: ToldInSeveralWays,
    not_read: &'a mut dyn FnMut(ListedMember),
    end_records: MarksOf<'a, 'o>,
    records: ReadInPieces<'a, 'o>,
    headers: ReadInPieces<'a, 'o>,
    last_statement_at: u64,
}

#[derive(Clone, Copy)]
struct DataOfAMember {
    starts_at: u64,
    ends_at: u64,
    is_stored: bool,
}

impl DataOfAMember {
    const fn holds(&self, at: u64) -> bool {
        self.starts_at <= at && at < self.ends_at
    }
}

struct CentralRecord {
    at: u64,
    length: u64,
    fixed: [u8; 46],
    sizes: Option<DeclaredSizes>,
    local_header_at: Option<u64>,
}

enum Followed {
    ToItsEnd { listed: u64, some_share_bytes: bool },
    Contradicted,
}

enum Standing {
    AsListed,
    NotRead { data_at: u64, length: u64 },
    ToldOtherwise { length: u64 },
    NothingLiesThere,
}

impl Settling<'_, '_> {
    fn settled(&mut self) -> Result<Settled, InputError> {
        let mut last: Option<Statement> = None;
        let mut told_in_compressed_data: Option<u64> = None;
        let mut lists_bytes_twice: Option<u64> = None;
        let mut before: Option<u64> = None;
        let mut next = self.next_end_record(0)?;
        while let Some(end_record) = next.take() {
            let at = end_record.at;
            next = self.next_end_record(at.saturating_add(1))?;
            let after = next.as_ref().map(|next| next.at);
            let beside = [before.replace(at), after];
            if self.is_read_apart(at, beside)? {
                continue;
            }
            let statement = Statement::of(self.archive, end_record)?;
            if let Some(data) = self.data_holding(at)? {
                match self.about_its_own_member(&statement, data)? {
                    AboutItsOwnMember::ReadWithIt => {}
                    AboutItsOwnMember::ReadOnlyBesideIt => {
                        told_in_compressed_data.get_or_insert(at);
                    }
                    AboutItsOwnMember::No => return self.contradicted(&statement),
                }
                continue;
            }
            match &statement.leads_to {
                LeadsTo::NoDirectory => {}
                LeadsTo::Several(_) => return self.contradicted(&statement),
                LeadsTo::OneDirectory { directory, ends_at } => {
                    let followed = self.followed(directory, *ends_at, None)?;
                    match followed {
                        Followed::ToItsEnd {
                            listed,
                            some_share_bytes,
                        } if statement.lists_as_many_as(listed) => {
                            if some_share_bytes {
                                lists_bytes_twice.get_or_insert(at);
                            }
                        }
                        Followed::ToItsEnd { .. } | Followed::Contradicted => {
                            return self.contradicted(&statement);
                        }
                    }
                }
            }
            self.last_statement_at = at;
            last = Some(statement);
        }
        let Some(last) = last else {
            return Ok(told_in_compressed_data
                .map_or(Settled::EveryListedMemberIsAccountedFor, |at| {
                    Settled::Contradicted { at }
                }));
        };
        if self.leaves_its_archive_untold(&last)? {
            return self.contradicted(&last);
        }
        if let Some(at) = lists_bytes_twice {
            return Ok(Settled::BytesAreListedTwice { at });
        }
        Ok(match told_in_compressed_data {
            Some(at) if !last.is_read_alike_from_either_end(self.archive) => {
                Settled::Contradicted { at }
            }
            _ => Settled::EveryListedMemberIsAccountedFor,
        })
    }

    fn is_read_apart(
        &self,
        at: u64,
        end_records_beside_it: [Option<u64>; 2],
    ) -> Result<bool, InputError> {
        let Some(part) = self.read.part_waiting_with(at) else {
            return Ok(self.read.scanned_apart(at));
        };
        let is_the_only_one = !end_records_beside_it
            .into_iter()
            .flatten()
            .any(|beside| part.offset <= beside && beside < part.end());
        if is_the_only_one {
            return Ok(true);
        }
        let start = read_within(self.archive, part.offset, LOCAL_HEADER_MAGIC.length())?;
        Ok(start.as_deref() != Some(LOCAL_HEADER_MAGIC))
    }

    fn next_end_record(&mut self, from: u64) -> Result<Option<EndRecord>, InputError> {
        let mut at = from;
        while let Some(found) = self.end_records.next_from(at)? {
            let fixed = read_within(self.archive, found, END_RECORD_LENGTH)?.unwrap_or_default();
            if let Some(end_record) = EndRecord::at_the_start_of(&fixed, found) {
                return Ok(Some(end_record));
            }
            at = found.saturating_add(1);
        }
        Ok(None)
    }

    fn contradicted(&mut self, statement: &Statement) -> Result<Settled, InputError> {
        if self.told_in_several_ways == ToldInSeveralWays::HandedOn {
            let one;
            let directories = match &statement.leads_to {
                LeadsTo::NoDirectory => &[],
                LeadsTo::OneDirectory { directory, .. } => {
                    one = [*directory];
                    one.as_slice()
                }
                LeadsTo::Several(several) => several.as_slice(),
            };
            for directory in directories {
                self.what_one_way_tells_of_handed_on(directory)?;
            }
        }
        Ok(Settled::Contradicted {
            at: statement.end_record.at,
        })
    }

    fn what_one_way_tells_of_handed_on(&mut self, directory: &Directory) -> Result<(), InputError> {
        let mut at = directory.starts_at;
        while let Some(record) = self.central_record_at(at)? {
            at = at.saturating_add(record.length);
            let Some(place) = record.local_header_at.and_then(|at| directory.place_of(at)) else {
                continue;
            };
            match self.standing_of(&record, place)? {
                Standing::AsListed | Standing::NothingLiesThere => {}
                Standing::NotRead { length, .. } | Standing::ToldOtherwise { length } => {
                    self.handed_on(&record, place, length);
                }
            }
        }
        Ok(())
    }

    fn handed_on(&mut self, record: &CentralRecord, starts_at: u64, length: u64) {
        if let Some(sizes) = record.sizes {
            (self.not_read)(ListedMember {
                starts_at,
                length,
                told: ToldByItsListing {
                    compressed_size: sizes.compressed,
                    real_size: sizes.real,
                    method: Fields::of(&record.fixed).u16_at(10),
                },
            });
        }
    }

    fn followed(
        &mut self,
        directory: &Directory,
        ends_at: u64,
        only_within: Option<DataOfAMember>,
    ) -> Result<Followed, InputError> {
        let mut listed = 0u64;
        let mut at = directory.starts_at;
        let mut found_after = self.last_statement_at;
        let mut handed_on = 0..0;
        let mut some_share_bytes = false;
        while at < ends_at {
            let Some(record) = self.central_record_at(at)? else {
                at = self.past_a_signature_at(at)?;
                break;
            };
            at = at.saturating_add(record.length);
            listed = listed.saturating_add(1);
            let Some(told_at) = record.local_header_at else {
                return Ok(Followed::Contradicted);
            };
            let place = directory.place_of(told_at);
            if let Some(data) = only_within {
                if place.is_some_and(|place| data.holds(place)) {
                    continue;
                }
                return Ok(Followed::Contradicted);
            }
            let place = place.unwrap_or(u64::MAX);
            match self.standing_of(&record, place)? {
                Standing::AsListed => found_after = place.saturating_add(1),
                Standing::NotRead { data_at, length } => {
                    some_share_bytes |=
                        self.data_holding(place)?.is_some() || handed_on.contains(&place);
                    self.handed_on(&record, place, length);
                    handed_on = data_at..place.saturating_add(length);
                    found_after = place.saturating_add(1);
                }
                Standing::ToldOtherwise { .. } => return Ok(Followed::Contradicted),
                Standing::NothingLiesThere => {
                    let another_program_finds_one = !directory.is_where_it_is_said_to_be()
                        && holds_the_magic(self.archive, told_at, LOCAL_HEADER_MAGIC)?;
                    if another_program_finds_one {
                        return Ok(Followed::Contradicted);
                    }
                    if record.sizes == Some(NOTHING) {
                        continue;
                    }
                    match self.read_elsewhere(&record, found_after)? {
                        Some(found_at)
                            if directory.is_moved_as_the_records_of_a_spreadsheet_move_one(
                                place, found_at,
                            ) && holds_the_magic(self.archive, 0, START_OF_A_SPREADSHEET)? =>
                        {
                            found_after = found_at.saturating_add(1);
                        }
                        _ => return Ok(Followed::Contradicted),
                    }
                }
            }
        }
        Ok(if at == ends_at {
            Followed::ToItsEnd {
                listed,
                some_share_bytes,
            }
        } else {
            Followed::Contradicted
        })
    }

    fn past_a_signature_at(&self, at: u64) -> Result<u64, InputError> {
        let header = read_within(self.archive, at, SIGNATURE_HEADER_LENGTH)?.unwrap_or_default();
        Ok(if header.starts_with(SIGNATURE_MAGIC) {
            at.saturating_add(SIGNATURE_HEADER_LENGTH)
                .saturating_add(u64::from(Fields::of(&header).u16_at(4)))
        } else {
            at
        })
    }

    fn central_record_at(&mut self, at: u64) -> Result<Option<CentralRecord>, InputError> {
        let Some(fixed) = self.records.read::<46>(at)? else {
            return Ok(None);
        };
        if !fixed.starts_with(CENTRAL_RECORD_MAGIC) {
            return Ok(None);
        }
        charge_a_structure(self.archive)?;
        let fields = Fields::of(&fixed);
        let told = told_by_a_central_record(self.archive, at, &fields)?;
        Ok(Some(CentralRecord {
            at,
            length: central_record_length(&fields),
            fixed,
            sizes: told.sizes,
            local_header_at: told.local_header_at,
        }))
    }

    fn standing_of(&mut self, record: &CentralRecord, place: u64) -> Result<Standing, InputError> {
        let Some(header) = self.local_header_at(place)? else {
            return Ok(Standing::NothingLiesThere);
        };
        let local = Fields::of(&header);
        let data_at = data_of_a_header_at(place, &local);
        let packed = record.sizes.map_or(0, |sizes| sizes.compressed);
        let data_ends_at = data_at.saturating_add(packed);
        let length = data_ends_at
            .min(self.archive.length())
            .saturating_sub(place);
        let is_whole = data_ends_at <= self.archive.length();
        let read = self
            .read
            .first_from(place)
            .and_then(|(at, read)| (at == place).then_some(read));
        if read == Some(HowRead::NamedAsLeftOut) {
            return Ok(Standing::AsListed);
        }
        let agree = is_whole
            && headers_agree(&local, record)
            && read.is_none_or(|read| read_as_listed(read, &local, record))
            && self.names_agree(record, place, &local)?;
        if !agree {
            return Ok(Standing::ToldOtherwise { length });
        }
        if read.is_some() {
            return Ok(Standing::AsListed);
        }
        if !self.holds_nothing(record, data_at)?
            && record.sizes.is_none_or(DeclaredSizes::either_is_nothing)
        {
            return Ok(Standing::ToldOtherwise { length });
        }
        Ok(Standing::NotRead { data_at, length })
    }

    fn holds_nothing(&self, record: &CentralRecord, data_at: u64) -> Result<bool, InputError> {
        let Some(sizes) = record.sizes else {
            return Ok(false);
        };
        let fields = Fields::of(&record.fixed);
        holds_nothing_as_told(
            self.archive,
            data_at,
            sizes,
            fields.u16_at(10),
            fields.u16_at(8),
        )
    }

    fn read_elsewhere(
        &mut self,
        record: &CentralRecord,
        after: u64,
    ) -> Result<Option<u64>, InputError> {
        let Some((found_at, _)) = self.read.first_from(after) else {
            return Ok(None);
        };
        Ok(match self.standing_of(record, found_at)? {
            Standing::AsListed => Some(found_at),
            Standing::NotRead { .. }
            | Standing::ToldOtherwise { .. }
            | Standing::NothingLiesThere => None,
        })
    }

    fn local_header_at(&mut self, at: u64) -> Result<Option<[u8; 30]>, InputError> {
        let header = self.headers.read::<30>(at)?;
        Ok(header.filter(|header| header.starts_with(LOCAL_HEADER_MAGIC)))
    }

    fn names_agree(
        &mut self,
        record: &CentralRecord,
        place: u64,
        local: &Fields<'_>,
    ) -> Result<bool, InputError> {
        let listed_at = record.at.saturating_add(CENTRAL_RECORD_LENGTH);
        let listed_length = u64::from(Fields::of(&record.fixed).u16_at(28));
        let local_length = u64::from(local.u16_at(26));
        let local_at = place.saturating_add(LOCAL_HEADER_LENGTH);
        let listed = self.records.held(listed_at, listed_length)?;
        let named = self.headers.held(local_at, local_length)?;
        Ok(listed.zip(named).is_some_and(|(listed, named)| {
            listed.len() == named.len() && alike_but_for_separators(listed, named)
        }))
    }

    fn data_holding(&mut self, at: u64) -> Result<Option<DataOfAMember>, InputError> {
        let Some((starts_at, read)) = self.read.last_up_to(at) else {
            return Ok(None);
        };
        let Some(header) = self.local_header_at(starts_at)? else {
            return Ok(None);
        };
        let local = Fields::of(&header);
        let (packed, method) = match read {
            HowRead::NamedAsLeftOut => return Ok(None),
            HowRead::As { sizes, method } => (sizes.compressed, method),
            HowRead::AsItsLocalHeaderTells => (u64::from(local.u32_at(18)), local.u16_at(8)),
        };
        let data_at = data_of_a_header_at(starts_at, &local);
        let data = DataOfAMember {
            starts_at: data_at,
            ends_at: data_at.saturating_add(packed),
            is_stored: method == STORED,
        };
        Ok(data.holds(at).then_some(data))
    }

    fn about_its_own_member(
        &mut self,
        statement: &Statement,
        data: DataOfAMember,
    ) -> Result<AboutItsOwnMember, InputError> {
        if matches!(statement.leads_to, LeadsTo::NoDirectory) {
            return Ok(AboutItsOwnMember::ReadWithIt);
        }
        if !data.is_stored {
            return Ok(AboutItsOwnMember::ReadOnlyBesideIt);
        }
        let stays_inside = match &statement.leads_to {
            LeadsTo::NoDirectory => true,
            LeadsTo::OneDirectory { directory, ends_at } => {
                data.holds(directory.starts_at)
                    && matches!(
                        self.followed(directory, *ends_at, Some(data))?,
                        Followed::ToItsEnd { .. }
                    )
            }
            LeadsTo::Several(several) => {
                !several.is_empty()
                    && several.iter().all(|directory| {
                        data.holds(directory.starts_at) && !directory.is_where_it_is_said_to_be()
                    })
            }
        };
        Ok(if stays_inside {
            AboutItsOwnMember::ReadWithIt
        } else {
            AboutItsOwnMember::No
        })
    }

    fn leaves_its_archive_untold(&self, last: &Statement) -> Result<bool, InputError> {
        let leads_to_none = matches!(last.leads_to, LeadsTo::NoDirectory);
        let ends_the_object = last.end_record.ends_at() >= self.archive.length();
        if leads_to_none
            && !last.lists_nothing
            && (self.read.is_the_archives_own_module()
                || (ends_the_object && last.leaves_room_for_its_directory()))
        {
            return Ok(true);
        }
        let starts_inside_a_member = !leads_to_none
            && last.end_record.volume > 0
            && !holds_the_magic(self.archive, 0, START_OF_EVERY_MAGIC)?;
        Ok(starts_inside_a_member || (leads_to_none && self.leads_near_a_directory(last)?))
    }

    fn leads_near_a_directory(&self, statement: &Statement) -> Result<bool, InputError> {
        let end_record = &statement.end_record;
        let from = [
            Some(u64::from(end_record.directory_said_to_start_at)),
            end_record
                .at
                .checked_sub(u64::from(end_record.directory_length)),
        ];
        let Some(from) = from
            .into_iter()
            .flatten()
            .filter(|from| *from < end_record.at)
            .min()
        else {
            return Ok(false);
        };
        let mut central_records = MarksOf::of(self.archive, CENTRAL_RECORD_MAGIC);
        let mut at = from;
        while let Some(found) = central_records.next_from(at)?
            && found < end_record.at
        {
            charge_a_structure(self.archive)?;
            let listed_at = read_within(self.archive, found, CENTRAL_RECORD_LENGTH)?
                .map(|record| u64::from(Fields::of(&record).u32_at(42)));
            if let Some(listed_at) = listed_at {
                let moved_as_the_directory_is = Directory {
                    starts_at: found,
                    said_to_start_at: from,
                }
                .place_of(listed_at);
                for place in [Some(listed_at), moved_as_the_directory_is]
                    .into_iter()
                    .flatten()
                {
                    if holds_the_magic(self.archive, place, LOCAL_HEADER_MAGIC)? {
                        return Ok(true);
                    }
                }
            }
            at = found.saturating_add(1);
        }
        Ok(false)
    }
}

enum AboutItsOwnMember {
    ReadWithIt,
    ReadOnlyBesideIt,
    No,
}

const NOTHING: DeclaredSizes = DeclaredSizes {
    compressed: 0,
    real: 0,
};

fn data_of_a_header_at(at: u64, header: &Fields<'_>) -> u64 {
    [26, 28]
        .iter()
        .fold(at.saturating_add(LOCAL_HEADER_LENGTH), |end, length| {
            end.saturating_add(u64::from(header.u16_at(*length)))
        })
}

fn headers_agree(local: &Fields<'_>, record: &CentralRecord) -> bool {
    let central = Fields::of(&record.fixed);
    let Some(told) = record.sizes else {
        return false;
    };
    let follow_the_data = local.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0;
    let size_agrees = |field: usize, told: u64| match local.u32_at(field) {
        SIZE_IN_A_ZIP64_FIELD => true,
        0 if follow_the_data => true,
        size => u64::from(size) == told,
    };
    local.u16_at(8) == central.u16_at(10)
        && (local.u16_at(6) ^ central.u16_at(8)) & ENCRYPTED == 0
        && size_agrees(18, told.compressed)
        && size_agrees(22, told.real)
}

fn read_as_listed(read: HowRead, local: &Fields<'_>, record: &CentralRecord) -> bool {
    match read {
        HowRead::NamedAsLeftOut => true,
        HowRead::As { sizes, method } => {
            Some(sizes) == record.sizes && method == Fields::of(&record.fixed).u16_at(10)
        }
        HowRead::AsItsLocalHeaderTells => {
            record.sizes
                == Some(DeclaredSizes {
                    compressed: u64::from(local.u32_at(18)),
                    real: u64::from(local.u32_at(22)),
                })
        }
    }
}
