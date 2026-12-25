use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::{IfItFails, ListedMember, ReadAs, ToldByItsListing};
use crate::object::Object;
use crate::zip::carried_data::{CarriedData, data_of_a_header_at};
use crate::zip::directories::{
    CENTRAL_RECORD_MAGIC, END_RECORD_LENGTH, END_RECORD_MAGIC, EndRecord, LOCAL_HEADER_LENGTH,
    LOCAL_HEADER_MAGIC, SIZE_IN_A_ZIP64_FIELD, ZIP64_END_LOCATOR_LENGTH, ZIP64_END_LOCATOR_MAGIC,
    ZIP64_END_RECORD_LENGTH, ZIP64_END_RECORD_MAGIC, central_record_length, charge_a_structure,
    charge_searched, last_end_record,
};
use crate::zip::listed_sizes::{each_way_a_zip64_field_tells, sizes_told_by_a_local_header};
use crate::zip::marks::{MarksOf, SearchedForAMark};
use crate::zip::read_in_pieces::ReadInPieces;
use crate::zip::settlement::{HowRead, MembersRead};

const STORED: u16 = 0;
const PLACES_COUNT_MODULO: u64 = 0xffff_ffff;
const RECORDS_READ_FOR_EACH_BYTE: u64 = 4;
const PACKED_BYTES_READ_FOR_EACH_BYTE: u64 = 4;
const READ_HOWEVER_SHORT_THE_FILE: u64 = 64 * 1024;
const MOST_HELD_TO_TELL_REPEATS: usize = 65_536;
const LENGTH_A_ZIP64_RECORD_DOES_NOT_COUNT: u64 = 12;
const AN_END_RECORD_IS_LOOKED_FOR_WITHIN: u64 = 0x1_0011;
const START_OF_EVERY_MARK: &[u8] = b"PK";
const MARKS_A_DIRECTORY_IS_LOOKED_FOR_BY: [&[u8]; 3] = [
    CENTRAL_RECORD_MAGIC,
    END_RECORD_MAGIC,
    ZIP64_END_RECORD_MAGIC,
];
const MARKS_TAKEN_FOR_A_RECORDS: [&[u8]; 5] = [
    LOCAL_HEADER_MAGIC,
    b"PK\x07\x08",
    ZIP64_END_LOCATOR_MAGIC,
    ZIP64_END_RECORD_MAGIC,
    b"PK\x05\x05",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Reading {
    data_at: u64,
    method: u16,
    packed: u64,
}

pub struct ReadingsMade {
    made: BTreeSet<(Reading, bool)>,
}

impl ReadingsMade {
    pub const fn none() -> Self {
        Self {
            made: BTreeSet::new(),
        }
    }

    pub fn note(&mut self, data_at: u64, method: u16, packed: u64) {
        let reading = Reading {
            data_at,
            method,
            packed,
        };
        self.is_new(reading, IfItFails::TheFileIsNamed);
    }

    fn is_new(&mut self, reading: Reading, if_it_fails: IfItFails) -> bool {
        let names_the_file = if_it_fails == IfItFails::TheFileIsNamed;
        if self.made.contains(&(reading, true)) {
            return false;
        }
        if self.made.len() >= MOST_HELD_TO_TELL_REPEATS {
            self.made.clear();
        }
        self.made.insert((reading, names_the_file))
    }
}

struct EndOfADirectory {
    at: u64,
    directory_length: u64,
    said_to_start_at: u64,
    is_told_by_the_last: bool,
    looked_for_from: LookedForFrom,
}

#[derive(Clone, Copy)]
enum LookedForFrom {
    WhereItsLengthLeads,
    WhereItIsSaidToBe,
}

#[derive(Clone, Copy)]
enum Way {
    ByItsLength,
    ByItsLengthWhereTheLastMisleads,
    ByTheLengthOfTheLast,
    ByTheLengthOfTheLastWithPlacesOutright,
    OutrightWhereTheLengthOfTheLastMisleads,
    FromTheFirstHeader,
    FromTheFirstHeaderWhereTheLastMisleads,
    WhereItIsSaidToBe,
    FromTheNextMark,
}

impl Way {
    const fn its_own_bit(self) -> u16 {
        match self {
            Self::ByItsLength => 1 << 0,
            Self::ByItsLengthWhereTheLastMisleads => 1 << 1,
            Self::ByTheLengthOfTheLast => 1 << 2,
            Self::ByTheLengthOfTheLastWithPlacesOutright => 1 << 3,
            Self::OutrightWhereTheLengthOfTheLastMisleads => 1 << 4,
            Self::FromTheFirstHeader => 1 << 5,
            Self::FromTheFirstHeaderWhereTheLastMisleads => 1 << 6,
            Self::WhereItIsSaidToBe => 1 << 7,
            Self::FromTheNextMark => 1 << 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Ways(u16);

impl Ways {
    const TAKEN_WITHOUT_A_HEADERS_MARK: Self = Self::of(&[Way::WhereItIsSaidToBe]);
    const GOING_ON_PAST_OTHER_MARKS: Self = Self::of(&[
        Way::ByTheLengthOfTheLast,
        Way::ByTheLengthOfTheLastWithPlacesOutright,
    ]);
    const GOING_ON_PAST_DAMAGE: Self = Self::of(&[
        Way::ByItsLengthWhereTheLastMisleads,
        Way::ByTheLengthOfTheLast,
        Way::OutrightWhereTheLengthOfTheLastMisleads,
        Way::FromTheFirstHeaderWhereTheLastMisleads,
    ]);
    const READING_AS_THE_HEADER_TELLS: Self = Self::of(&[
        Way::ByItsLength,
        Way::ByItsLengthWhereTheLastMisleads,
        Way::ByTheLengthOfTheLast,
        Way::OutrightWhereTheLengthOfTheLastMisleads,
        Way::FromTheFirstHeader,
        Way::FromTheFirstHeaderWhereTheLastMisleads,
        Way::FromTheNextMark,
    ]);
    const ALIKE_IN_A_COPY: Self = Self::of(&[
        Way::ByItsLength,
        Way::ByItsLengthWhereTheLastMisleads,
        Way::ByTheLengthOfTheLast,
    ]);
    const TELLING_FOR_THE_WHOLE_FILE: Self = Self::of(&[Way::ByTheLengthOfTheLast]);

    const fn of(ways: &[Way]) -> Self {
        let mut held = 0;
        let mut left = ways;
        while let [way, rest @ ..] = left {
            held |= way.its_own_bit();
            left = rest;
        }
        Self(held)
    }

    const fn with(self, others: Self) -> Self {
        Self(self.0 | others.0)
    }

    const fn hold_any_of(self, others: Self) -> bool {
        self.0 & others.0 != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Followed {
    starts_at: u64,
    base: u64,
    ways: Ways,
}

#[derive(Default)]
struct WaysTo(Vec<Followed>);

impl WaysTo {
    fn note(&mut self, way: Way, starts_at: u64, base: u64) {
        let ways = Ways::of(&[way]);
        let alike = self
            .0
            .iter_mut()
            .find(|followed| (followed.starts_at, followed.base) == (starts_at, base));
        match alike {
            Some(followed) => followed.ways = followed.ways.with(ways),
            None => self.0.push(Followed {
                starts_at,
                base,
                ways,
            }),
        }
    }

    fn those_going_on_past_damage_first(mut self) -> Vec<Followed> {
        self.0
            .sort_by_key(|followed| !followed.ways.hold_any_of(Ways::GOING_ON_PAST_DAMAGE));
        self.0
    }
}

pub struct EveryReading<'a, 'o> {
    archive: &'a Object<'o>,
    read: &'a dyn MembersRead,
    carried: CarriedData<'a, 'o>,
    made: &'a mut ReadingsMade,
    not_made: &'a mut dyn FnMut(ListedMember),
    records: ReadInPieces<'a, 'o>,
    headers: ReadInPieces<'a, 'o>,
    first_header_at: Option<u64>,
    the_last_misleads: bool,
    followed: BTreeSet<Followed>,
    next_marks: NextMarks,
    left_for_records: u64,
    left_for_packed_bytes: u64,
    first_left_out_at: Option<u64>,
}

impl<'a, 'o> EveryReading<'a, 'o> {
    pub fn not_made_yet(
        archive: &'a Object<'o>,
        read: &'a dyn MembersRead,
        made: &'a mut ReadingsMade,
        not_made: &'a mut dyn FnMut(ListedMember),
    ) -> Result<Option<u64>, InputError> {
        let for_each_byte = |units: u64| {
            archive
                .length()
                .saturating_mul(units)
                .saturating_add(READ_HOWEVER_SHORT_THE_FILE)
        };
        let mut every = Self {
            archive,
            read,
            carried: CarriedData::of(archive, read),
            made,
            not_made,
            records: ReadInPieces::of(archive),
            headers: ReadInPieces::of(archive),
            first_header_at: MarksOf::of(archive, LOCAL_HEADER_MAGIC).next_from(0)?,
            the_last_misleads: false,
            followed: BTreeSet::new(),
            next_marks: NextMarks::none_sought(),
            left_for_records: for_each_byte(RECORDS_READ_FOR_EACH_BYTE),
            left_for_packed_bytes: for_each_byte(PACKED_BYTES_READ_FOR_EACH_BYTE),
            first_left_out_at: None,
        };
        every.each_end_record_followed()?;
        Ok(every.first_left_out_at)
    }

    fn each_end_record_followed(&mut self) -> Result<(), InputError> {
        let last = LastEndRecord::of(self.archive)?;
        let end_records_are_met_as_headers =
            last.is_too_far_from_the_end_of(self.archive) && self.starts_as_an_archive()?;
        self.the_last_misleads = self.does_the_last_mislead(&last)?;
        if let Some(unmarked) = &last.zip64_record_without_its_mark {
            self.each_way_followed(unmarked, None)?;
        }
        let mut end_records = MarksOf::of(self.archive, END_RECORD_MAGIC);
        let mut wide_records = MarksOf::of(self.archive, ZIP64_END_RECORD_MAGIC);
        let mut next = end_records.next_from(0)?;
        let mut next_wide = wide_records.next_from(0)?;
        let mut wide_before: Option<EndOfADirectory> = None;
        loop {
            match (next, next_wide) {
                (end_record_at, Some(at)) if end_record_at.is_none_or(|next| at < next) => {
                    if let Some(before) = wide_before.take() {
                        self.followed_where_it_stands(&before)?;
                    }
                    wide_before = EndOfADirectory::told_by_a_zip64_record(self.archive, at, &last)?;
                    next_wide = wide_records.next_from(at.saturating_add(1))?;
                }
                (Some(at), _) => {
                    let wide = wide_before.take();
                    if let Some(end) =
                        EndOfADirectory::told_by_an_end_record(self.archive, at, &last)?
                    {
                        if end_records_are_met_as_headers
                            && !self.ends_a_directory(&end, wide.as_ref())?
                        {
                            self.end_record_read_as_a_header(at)?;
                        }
                        self.followed_with_the_zip64_record_before(&end, wide)?;
                    }
                    next = end_records.next_from(at.saturating_add(1))?;
                }
                (None, _) => break,
            }
        }
        if let Some(before) = wide_before {
            self.followed_where_it_stands(&before)?;
        }
        Ok(())
    }

    fn starts_as_an_archive(&self) -> Result<bool, InputError> {
        let mark = read_within(self.archive, 0, LOCAL_HEADER_MAGIC.length())?.unwrap_or_default();
        Ok([LOCAL_HEADER_MAGIC, END_RECORD_MAGIC].contains(&mark.as_slice()))
    }

    fn ends_a_directory(
        &mut self,
        end: &EndOfADirectory,
        wide: Option<&EndOfADirectory>,
    ) -> Result<bool, InputError> {
        for told in [Some(end), wide].into_iter().flatten() {
            let Some(starts_at) = told.directory_by_its_length() else {
                continue;
            };
            let mut at = starts_at;
            while at < told.at
                && let Some(fixed) = self.records.read::<46>(at)?
                && fixed.starts_with(CENTRAL_RECORD_MAGIC)
            {
                charge_a_structure(self.archive)?;
                at = at.saturating_add(central_record_length(&Fields::of(&fixed)));
            }
            if starts_at < told.at
                && at == told.at
                && self.carried.member_holding(starts_at)?.is_none()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn end_record_read_as_a_header(&mut self, at: u64) -> Result<(), InputError> {
        charge_a_structure(self.archive)?;
        if let Some(header) = self.headers.read::<30>(at)? {
            let local = Fields::of(&header);
            let data_at = data_of_a_header_at(at, &local);
            for read in self.as_its_header_tells(at, &local, 0)? {
                self.handed_on(data_at, read, IfItFails::NothingIsNamed);
            }
        }
        Ok(())
    }

    fn followed_with_the_zip64_record_before(
        &mut self,
        end: &EndOfADirectory,
        wide: Option<EndOfADirectory>,
    ) -> Result<(), InputError> {
        let is_told_in_eight_bytes = end.directory_length == u64::from(SIZE_IN_A_ZIP64_FIELD);
        let directory_at = wide
            .as_ref()
            .filter(|_| is_told_in_eight_bytes)
            .unwrap_or(end)
            .directory_by_its_length();
        let copy = self
            .carried
            .copy_around_an_end_record(end.at, directory_at.unwrap_or(end.at))?;
        if let Some(wide) = wide {
            match &copy {
                Some(copy) if copy.contains(&wide.at) => {
                    self.each_way_followed(&wide, Some(copy))?;
                }
                Some(_) | None => self.followed_where_it_stands(&wide)?,
            }
        }
        self.each_way_followed(end, copy.as_ref())
    }

    fn followed_where_it_stands(&mut self, end: &EndOfADirectory) -> Result<(), InputError> {
        let copy = self.carried.as_it_stands_around(end.at)?;
        self.each_way_followed(end, copy.as_ref())
    }

    fn each_way_followed(
        &mut self,
        end: &EndOfADirectory,
        copy: Option<&Range<u64>>,
    ) -> Result<(), InputError> {
        charge_a_structure(self.archive)?;
        for way in self.ways_to(end)?.those_going_on_past_damage_first() {
            if self.followed.len() >= MOST_HELD_TO_TELL_REPEATS {
                self.followed.clear();
            }
            if self.followed.insert(way) {
                self.records_from(&way, copy)?;
            }
        }
        Ok(())
    }

    fn ways_to(&mut self, end: &EndOfADirectory) -> Result<WaysTo, InputError> {
        let said = end.said_to_start_at;
        let by_its_length = end.directory_by_its_length();
        let mut ways = WaysTo::default();
        ways.note(Way::WhereItIsSaidToBe, said, 0);
        if let Some(starts_at) = by_its_length {
            let base = starts_at.wrapping_sub(said);
            if end.is_told_by_the_last {
                ways.note(Way::ByTheLengthOfTheLast, starts_at, base);
                ways.note(Way::ByTheLengthOfTheLastWithPlacesOutright, starts_at, 0);
                if self.length_misleads(starts_at, said)? {
                    let misled = Way::OutrightWhereTheLengthOfTheLastMisleads;
                    ways.note(misled, starts_at, 0);
                    ways.note(misled, said, 0);
                }
            } else {
                let way = if self.the_last_misleads {
                    Way::ByItsLengthWhereTheLastMisleads
                } else {
                    Way::ByItsLength
                };
                ways.note(way, starts_at, base);
            }
        }
        if let Some(first) = self.first_header_at {
            let way = if self.the_last_misleads {
                Way::FromTheFirstHeaderWhereTheLastMisleads
            } else {
                Way::FromTheFirstHeader
            };
            ways.note(way, first.saturating_add(said), first);
        }
        let looked_for_from = match end.looked_for_from {
            LookedForFrom::WhereItsLengthLeads => by_its_length.unwrap_or(0),
            LookedForFrom::WhereItIsSaidToBe => said,
        };
        if let Some(found) = self.next_marks.next_from(self.archive, looked_for_from)?
            && by_its_length != Some(found)
        {
            ways.note(Way::FromTheNextMark, found, found.wrapping_sub(said));
        }
        Ok(ways)
    }

    fn does_the_last_mislead(&mut self, last: &LastEndRecord) -> Result<bool, InputError> {
        let archive = self.archive;
        let mut told = Vec::new();
        if let Some(at) = last.at {
            told.extend(EndOfADirectory::told_by_an_end_record(archive, at, last)?);
        }
        for at in last.zip64_records_at.into_iter().flatten() {
            told.extend(EndOfADirectory::told_by_a_zip64_record(archive, at, last)?);
        }
        for end in told {
            if let Some(starts_at) = end.directory_by_its_length()
                && !self.length_misleads(starts_at, end.said_to_start_at)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn length_misleads(&mut self, starts_at: u64, said: u64) -> Result<bool, InputError> {
        if said == 0 && starts_at > 0 {
            return Ok(true);
        }
        let base = starts_at.wrapping_sub(said);
        let mut at = starts_at;
        while let Some(fixed) = self.records.read::<46>(at)?
            && fixed.starts_with(CENTRAL_RECORD_MAGIC)
        {
            charge_a_structure(self.archive)?;
            let central = Fields::of(&fixed);
            let told = each_way_a_zip64_field_tells(self.archive, at, &central)?;
            for told in told {
                let place = told.local_header_at.wrapping_add(base);
                let header = match self.place_in_the_file(place) {
                    Some(place) => self.headers.read::<30>(place)?,
                    None => None,
                };
                if header.is_none_or(|header| !header.starts_with(LOCAL_HEADER_MAGIC)) {
                    return Ok(true);
                }
            }
            at = at.saturating_add(central_record_length(&central));
        }
        Ok(at == starts_at)
    }

    fn records_from(
        &mut self,
        way: &Followed,
        copy: Option<&Range<u64>>,
    ) -> Result<(), InputError> {
        let mut copy = copy.filter(|_| way.ways.hold_any_of(Ways::ALIKE_IN_A_COPY));
        let mut at = way.starts_at;
        while let Some(fixed) = self.records.read::<46>(at)? {
            let is_marked_as_one = fixed.starts_with(CENTRAL_RECORD_MAGIC);
            if !is_marked_as_one {
                let is_taken_for_one = way.ways.hold_any_of(Ways::GOING_ON_PAST_OTHER_MARKS)
                    && MARKS_TAKEN_FOR_A_RECORDS
                        .iter()
                        .any(|mark| fixed.starts_with(mark));
                if !is_taken_for_one {
                    break;
                }
                copy = None;
            }
            charge_a_structure(self.archive)?;
            let length = central_record_length(&Fields::of(&fixed));
            let in_the_file = length.min(self.archive.length().saturating_sub(at));
            self.left_for_records = self.left_for_records.saturating_sub(in_the_file);
            if self.left_for_records == 0 {
                self.left_out(at);
                break;
            }
            let ends_at = at.saturating_add(length);
            let record = RecordRead {
                at,
                fixed,
                is_marked_as_one,
            };
            let around = copy.filter(|copy| copy.start <= at && ends_at <= copy.end);
            self.each_reading_of(&record, way, around)?;
            at = ends_at;
        }
        Ok(())
    }

    fn each_reading_of(
        &mut self,
        record: &RecordRead,
        way: &Followed,
        copy: Option<&Range<u64>>,
    ) -> Result<(), InputError> {
        let central = Fields::of(&record.fixed);
        let told = each_way_a_zip64_field_tells(self.archive, record.at, &central)?;
        for (index, told) in told.iter().enumerate() {
            let place = told.local_header_at.wrapping_add(way.base);
            let Some(place) = self.place_in_the_file(place) else {
                if index == 0
                    && record.is_marked_as_one
                    && way.ways.hold_any_of(Ways::TELLING_FOR_THE_WHOLE_FILE)
                {
                    self.left_out(record.at);
                }
                continue;
            };
            self.member_read_at(place, &central, told.compressed, way, copy)?;
        }
        Ok(())
    }

    fn place_in_the_file(&self, place: u64) -> Option<u64> {
        let last = self.archive.length().checked_sub(LOCAL_HEADER_LENGTH)?;
        [place, place & PLACES_COUNT_MODULO]
            .into_iter()
            .find(|place| *place <= last)
    }

    fn member_read_at(
        &mut self,
        place: u64,
        central: &Fields<'_>,
        packed: u64,
        way: &Followed,
        copy: Option<&Range<u64>>,
    ) -> Result<(), InputError> {
        charge_a_structure(self.archive)?;
        let Some(header) = self.headers.read::<30>(place)? else {
            return Ok(());
        };
        let is_marked = header.starts_with(LOCAL_HEADER_MAGIC);
        if !is_marked && !way.ways.hold_any_of(Ways::TAKEN_WITHOUT_A_HEADERS_MARK) {
            return Ok(());
        }
        let local = Fields::of(&header);
        let data_at = data_of_a_header_at(place, &local);
        let by_its_record = ReadAsTold {
            method: central.u16_at(10),
            packed,
            real: u64::from(central.u32_at(24)),
            flags: central.u16_at(8),
        };
        let mut read_as = vec![by_its_record];
        if is_marked {
            if !self.noted_as_made(place, data_at, &local) {
                return Ok(());
            }
            if way.ways.hold_any_of(Ways::READING_AS_THE_HEADER_TELLS) {
                read_as.extend(self.as_its_header_tells(place, &local, packed)?);
            }
        }
        let ends_at = read_as
            .iter()
            .map(|read| data_at.saturating_add(read.packed))
            .max()
            .unwrap_or(data_at);
        if is_marked && copy.is_some_and(|copy| copy.start <= place && ends_at <= copy.end) {
            return Ok(());
        }
        let if_it_fails = if way.ways.hold_any_of(Ways::GOING_ON_PAST_DAMAGE) && is_marked {
            IfItFails::TheFileIsNamed
        } else {
            IfItFails::NothingIsNamed
        };
        for read in read_as {
            self.handed_on(data_at, read, if_it_fails);
        }
        Ok(())
    }

    fn noted_as_made(&mut self, place: u64, data_at: u64, local: &Fields<'_>) -> bool {
        let read = self.read.first_from(place);
        let (method, packed) = match read.filter(|(at, _)| *at == place) {
            None | Some((_, HowRead::NamedAsLeftOut)) => return true,
            Some((_, HowRead::As { sizes, method })) => (method, sizes.compressed),
            Some((_, HowRead::AsItsLocalHeaderTells)) => {
                (local.u16_at(8), u64::from(local.u32_at(18)))
            }
        };
        self.made
            .note(data_at, method, self.packed_in_the_file(data_at, packed));
        true
    }

    fn as_its_header_tells(
        &self,
        place: u64,
        local: &Fields<'_>,
        packed_by_its_record: u64,
    ) -> Result<Vec<ReadAsTold>, InputError> {
        let told = sizes_told_by_a_local_header(self.archive, place, local)?;
        let as_told = ReadAsTold {
            method: local.u16_at(8),
            packed: if told.compressed == 0 {
                packed_by_its_record
            } else {
                told.compressed
            },
            real: told.real,
            flags: local.u16_at(6),
        };
        let as_long_as_its_content = (as_told.method == STORED).then_some(ReadAsTold {
            packed: told.real,
            ..as_told
        });
        Ok(std::iter::once(as_told)
            .chain(as_long_as_its_content)
            .collect())
    }

    fn packed_in_the_file(&self, data_at: u64, packed: u64) -> u64 {
        packed.min(self.archive.length().saturating_sub(data_at))
    }

    fn handed_on(&mut self, data_at: u64, read: ReadAsTold, if_it_fails: IfItFails) {
        let packed = self.packed_in_the_file(data_at, read.packed);
        let reading = Reading {
            data_at,
            method: read.method,
            packed,
        };
        if packed == 0 || !self.made.is_new(reading, if_it_fails) {
            return;
        }
        let Some(left) = self.left_for_packed_bytes.checked_sub(packed) else {
            self.left_out(data_at);
            return;
        };
        self.left_for_packed_bytes = left;
        (self.not_made)(ListedMember {
            starts_at: data_at,
            length: packed,
            told: ToldByItsListing {
                compressed_size: packed,
                real_size: if read.method == STORED {
                    packed
                } else {
                    read.real
                },
                method: read.method,
                read_as: ReadAs::DataAlone {
                    flags: read.flags,
                    if_it_fails,
                },
            },
        });
    }

    fn left_out(&mut self, at: u64) {
        self.first_left_out_at.get_or_insert(at);
    }
}

struct RecordRead {
    at: u64,
    fixed: [u8; 46],
    is_marked_as_one: bool,
}

#[derive(Clone, Copy)]
struct ReadAsTold {
    method: u16,
    packed: u64,
    real: u64,
    flags: u16,
}

impl EndOfADirectory {
    fn told_by_an_end_record(
        archive: &Object<'_>,
        at: u64,
        last: &LastEndRecord,
    ) -> Result<Option<Self>, InputError> {
        let fixed = read_within(archive, at, END_RECORD_LENGTH)?.unwrap_or_default();
        Ok(
            EndRecord::at_the_start_of(&fixed, at).map(|end_record| Self {
                at,
                directory_length: u64::from(end_record.directory_length),
                said_to_start_at: u64::from(end_record.directory_said_to_start_at),
                is_told_by_the_last: last.at == Some(at),
                looked_for_from: LookedForFrom::WhereItsLengthLeads,
            }),
        )
    }

    fn told_by_a_zip64_record(
        archive: &Object<'_>,
        at: u64,
        last: &LastEndRecord,
    ) -> Result<Option<Self>, InputError> {
        Ok(
            read_within(archive, at, ZIP64_END_RECORD_LENGTH)?.map(|record| {
                let fields = Fields::of(&record);
                Self {
                    at,
                    directory_length: fields.u64_at(40),
                    said_to_start_at: fields.u64_at(48),
                    is_told_by_the_last: last.zip64_records_at.contains(&Some(at)),
                    looked_for_from: LookedForFrom::WhereItIsSaidToBe,
                }
            }),
        )
    }

    const fn directory_by_its_length(&self) -> Option<u64> {
        self.at.checked_sub(self.directory_length)
    }
}

struct LastEndRecord {
    at: Option<u64>,
    zip64_records_at: [Option<u64>; 2],
    zip64_record_without_its_mark: Option<EndOfADirectory>,
}

impl LastEndRecord {
    fn of(archive: &Object<'_>) -> Result<Self, InputError> {
        let mut last = Self {
            at: last_end_record(archive)?.map(|end_record| end_record.at),
            zip64_records_at: [None; 2],
            zip64_record_without_its_mark: None,
        };
        let Some(locator_at) = last
            .at
            .and_then(|at| at.checked_sub(ZIP64_END_LOCATOR_LENGTH))
        else {
            return Ok(last);
        };
        let locator =
            read_within(archive, locator_at, ZIP64_END_LOCATOR_LENGTH)?.unwrap_or_default();
        let told_at = Fields::of(&locator).u64_at(8);
        if locator.starts_with(ZIP64_END_LOCATOR_MAGIC) {
            let right_before = locator_at.checked_sub(ZIP64_END_RECORD_LENGTH);
            last.zip64_records_at = [Some(told_at), right_before];
        }
        let record = read_within(archive, told_at, ZIP64_END_RECORD_LENGTH)?.unwrap_or_default();
        let ends_at = told_at
            .checked_add(LENGTH_A_ZIP64_RECORD_DOES_NOT_COUNT)
            .and_then(|counted_from| counted_from.checked_add(Fields::of(&record).u64_at(4)));
        if !record.is_empty() && ends_at == Some(locator_at) {
            last.zip64_records_at = [Some(told_at), last.zip64_records_at[1]];
            if !record.starts_with(ZIP64_END_RECORD_MAGIC) {
                last.zip64_record_without_its_mark =
                    EndOfADirectory::told_by_a_zip64_record(archive, told_at, &last)?;
            }
        }
        Ok(last)
    }
}

impl LastEndRecord {
    fn is_too_far_from_the_end_of(&self, archive: &Object<'_>) -> bool {
        self.at.is_some_and(|at| {
            at.saturating_add(AN_END_RECORD_IS_LOOKED_FOR_WITHIN) < archive.length()
        })
    }
}

struct NextMarks {
    starts_of_marks: SearchedForAMark,
    found_and_sought_from: BTreeMap<u64, u64>,
    none_from: u64,
}

impl NextMarks {
    const fn none_sought() -> Self {
        Self {
            starts_of_marks: SearchedForAMark::new(START_OF_EVERY_MARK),
            found_and_sought_from: BTreeMap::new(),
            none_from: u64::MAX,
        }
    }

    fn next_from(&mut self, archive: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
        if from >= self.none_from {
            return Ok(None);
        }
        let known = self
            .found_and_sought_from
            .range(from..)
            .next()
            .map(|(found, sought_from)| (*found, *sought_from));
        if let Some((found, _)) = known.filter(|(_, sought_from)| *sought_from <= from) {
            return Ok(Some(found));
        }
        let known_from = known.map_or(self.none_from, |(_, sought_from)| sought_from);
        let found = self.first_mark_between(archive, from..known_from)?;
        let next = found.or(known.map(|(found, _)| found));
        match next {
            Some(next) => {
                if self.found_and_sought_from.len() >= MOST_HELD_TO_TELL_REPEATS {
                    self.found_and_sought_from.clear();
                }
                self.found_and_sought_from.insert(next, from);
            }
            None => self.none_from = from,
        }
        Ok(next)
    }

    fn first_mark_between(
        &mut self,
        archive: &Object<'_>,
        starts: Range<u64>,
    ) -> Result<Option<u64>, InputError> {
        let mut from = starts.start;
        while let Some(at) =
            self.starts_of_marks
                .next_between(archive, from..starts.end, &mut |read| {
                    charge_searched(archive, read)
                })?
        {
            charge_a_structure(archive)?;
            let mark = read_within(archive, at, CENTRAL_RECORD_MAGIC.length())?.unwrap_or_default();
            if MARKS_A_DIRECTORY_IS_LOOKED_FOR_BY.contains(&mark.as_slice()) {
                return Ok(Some(at));
            }
            from = at.saturating_add(1);
        }
        Ok(None)
    }
}
