mod records_found_by_their_mark;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::{IfItFails, ListedMember, ReadAs, ToldByItsListing, ToldOfItsContent};
use crate::object::Object;
use crate::zip::carried_data::{CarriedData, data_of_a_header_at};
use crate::zip::directories::{
    CENTRAL_RECORD_MAGIC, END_RECORD_LENGTH, END_RECORD_MAGIC, EndRecord, LOCAL_HEADER_LENGTH,
    LOCAL_HEADER_MAGIC, SIZE_IN_A_ZIP64_FIELD, ZIP64_END_LOCATOR_LENGTH, ZIP64_END_LOCATOR_MAGIC,
    ZIP64_END_RECORD_LENGTH, ZIP64_END_RECORD_MAGIC, central_record_length, charge_a_structure,
    charge_searched, last_end_record,
};
use crate::zip::every_reading::records_found_by_their_mark::RecordsLedTo;
use crate::zip::every_statement::{
    DataOfAMember, EveryStatement, FLAGS_ENCRYPTED_DATA_GOES_BY, is_understood_with,
};
use crate::zip::headers::{CENTRAL_HEADER_LENGTH, ENCRYPTED, ENCRYPTION_HEADER_LENGTH, IMPLODED};
use crate::zip::listed_sizes::{
    EachWayTold, HowFieldsAreRead, ReadByOneWay, SizesLeftUntold, a_local_header_asks,
    each_way_a_central_record_tells, each_way_a_local_header_tells, is_negative,
    place_after_a_field_taken_for_a_full_one,
};
use crate::zip::marks::{RecordsMarked, SearchedForAMark};
use crate::zip::read_in_pieces::ReadInPieces;
use crate::zip::settlement::{HowRead, MembersRead};
use crate::zip::told_of_encrypted_data::ToldOfEncryptedData;

const STORED: u16 = 0;
const SHAPE_OF_IMPLODED_DATA: u16 = 0x0006;
const UNITS_FOR_A_ZIP64_FIELD: u64 = 12;
const PLACES_COUNT_MODULO: u64 = 0xffff_ffff;
const RECORDS_WALKED_FOR_EACH_BYTE: u64 = 1;
const RECORDS_READ_FOR_EACH_BYTE: u64 = 4;
const PACKED_BYTES_READ_FOR_EACH_BYTE: u64 = 4;
const READ_HOWEVER_SHORT_THE_FILE: u64 = 64 * 1024;
const MOST_HELD_TO_TELL_REPEATS: usize = 65_536;
const LENGTH_A_ZIP64_RECORD_DOES_NOT_COUNT: u64 = 12;
const AN_END_RECORD_IS_LOOKED_FOR_WITHIN: u64 = 0x1_0011;
const BLOCK_SEARCHED_FROM_ITS_LAST_BYTE: u64 = 8192;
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
    flags_it_goes_by: u16,
    judged_by: Option<Judgement>,
    is_decoded_though_stored: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Judgement {
    check: Option<u32>,
    length: u64,
    is_understood: bool,
    passwords_checked_by: [u8; 2],
    imploded_length: Option<u64>,
}

impl Judgement {
    fn of(read: ReadAsTold, told: ToldOfItsContent) -> Option<Self> {
        read.is_encrypted().then_some(Self {
            check: told.check,
            length: told.real_size,
            is_understood: told.is_understood,
            passwords_checked_by: told.bytes_that_may_check_a_password(),
            imploded_length: (read.method == IMPLODED).then_some(read.real),
        })
    }
}

impl Reading {
    fn of(data_at: u64, read: ReadAsTold, packed: u64, judged_by: Option<Judgement>) -> Self {
        let ReadAsTold { method, flags, .. } = read;
        let shape = if method == IMPLODED {
            SHAPE_OF_IMPLODED_DATA
        } else {
            0
        };
        let encryption = if read.is_encrypted() {
            FLAGS_ENCRYPTED_DATA_GOES_BY
        } else {
            ENCRYPTED
        };
        Self {
            data_at,
            method,
            packed,
            flags_it_goes_by: flags & (shape | encryption),
            judged_by,
            is_decoded_though_stored: false,
        }
    }

    const fn decoded_though_stored(self) -> Self {
        Self {
            is_decoded_though_stored: true,
            ..self
        }
    }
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

    pub fn note(
        &mut self,
        data_at: u64,
        read: ReadAsTold,
        judged_by: impl FnOnce() -> Result<EveryStatement, InputError>,
    ) -> Result<(), InputError> {
        if !read.is_encrypted() {
            self.note_as_judged(data_at, read, None);
            return Ok(());
        }
        let judged_by = judged_by()?;
        if judged_by.the_one_content_told().is_some() {
            for told in judged_by.each() {
                self.note_as_judged(data_at, read, Judgement::of(read, *told));
            }
        }
        Ok(())
    }

    fn note_as_judged(&mut self, data_at: u64, read: ReadAsTold, judged_by: Option<Judgement>) {
        let reading = Reading::of(data_at, read, read.packed, judged_by);
        self.is_new(reading, IfItFails::TheFileIsNamed);
        if read.is_stored_yet_grows() {
            self.is_new(reading.decoded_though_stored(), IfItFails::TheFileIsNamed);
        }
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
    WhereTheLastSaysItIs,
    ByTheLengthOfTheLastZip64Record,
    FromTheNextMark,
    ByItsMarkAlone,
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
            Self::WhereTheLastSaysItIs => 1 << 9,
            Self::ByTheLengthOfTheLastZip64Record => 1 << 10,
            Self::ByItsMarkAlone => 1 << 11,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Ways(u16);

impl Ways {
    const TAKEN_WITHOUT_A_HEADERS_MARK: Self = Self::of(&[Way::WhereItIsSaidToBe]);
    const LEADING_WHEREVER_A_RECORD_SAYS: Self = Self::of(&[
        Way::ByTheLengthOfTheLast,
        Way::ByTheLengthOfTheLastWithPlacesOutright,
        Way::WhereTheLastSaysItIs,
    ]);
    const GOING_ON_PAST_OTHER_MARKS: Self = Self::of(&[
        Way::ByTheLengthOfTheLast,
        Way::ByTheLengthOfTheLastWithPlacesOutright,
    ]);
    const GOING_ON_PAST_END_RECORDS: Self = Self::of(&[Way::ByTheLengthOfTheLastZip64Record]);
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
        Way::ByItsMarkAlone,
    ]);
    const ALIKE_IN_A_COPY: Self = Self::of(&[
        Way::ByItsLength,
        Way::ByItsLengthWhereTheLastMisleads,
        Way::ByTheLengthOfTheLast,
    ]);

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

pub struct EveryReading<'a, 'b, 'o> {
    archive: &'a Object<'o>,
    read: &'a dyn MembersRead,
    carried: CarriedData<'a, 'o>,
    made: &'a mut ReadingsMade,
    not_made: &'a mut dyn FnMut(ListedMember),
    encrypted: &'a mut ToldOfEncryptedData,
    records: ReadInPieces<'a, 'o>,
    headers: ReadInPieces<'a, 'o>,
    marked: &'a mut RecordsMarked<'b, 'o>,
    the_last_misleads: bool,
    followed: BTreeSet<Followed>,
    next_marks: NextMarks,
    also_from: Vec<Followed>,
    left_untold: SizesLeftUntold,
    left_untold_now: SizesLeftUntold,
    has_a_zip64_record: bool,
    walked: Option<(u64, u64)>,
    left_for_walks: u64,
    left_for_records: u64,
    left_for_packed_bytes: u64,
    first_left_out_at: Option<u64>,
    led_to: Option<RecordsLedTo>,
    led_to_an_encrypted_member: bool,
    leads_to_no_member_at: Option<u64>,
}

impl<'a, 'b, 'o> EveryReading<'a, 'b, 'o> {
    pub fn not_made_yet(
        archive: &'a Object<'o>,
        read: &'a dyn MembersRead,
        marked: &'a mut RecordsMarked<'b, 'o>,
        made: &'a mut ReadingsMade,
        not_made: &'a mut dyn FnMut(ListedMember),
        encrypted: &'a mut ToldOfEncryptedData,
        leads_to_no_directory_at: Option<u64>,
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
            encrypted,
            records: ReadInPieces::of(archive),
            headers: ReadInPieces::of(archive),
            marked,
            the_last_misleads: false,
            followed: BTreeSet::new(),
            next_marks: NextMarks::none_sought(),
            also_from: Vec::new(),
            left_untold: SizesLeftUntold::default(),
            left_untold_now: SizesLeftUntold::default(),
            has_a_zip64_record: false,
            walked: None,
            left_for_walks: for_each_byte(RECORDS_WALKED_FOR_EACH_BYTE),
            left_for_records: for_each_byte(RECORDS_READ_FOR_EACH_BYTE),
            left_for_packed_bytes: for_each_byte(PACKED_BYTES_READ_FOR_EACH_BYTE),
            first_left_out_at: None,
            led_to: read.passwords_are_listed().then(RecordsLedTo::default),
            led_to_an_encrypted_member: false,
            leads_to_no_member_at: leads_to_no_directory_at,
        };
        every.has_a_zip64_record = every.marked.zip64_records.next_from(0)?.is_some();
        loop {
            every.each_end_record_followed()?;
            if every.left_untold_now == every.left_untold {
                break;
            }
            every.left_untold = every.left_untold_now;
            every.followed.clear();
        }
        if let Some(led_to) = every.led_to.take() {
            every.each_record_no_end_record_leads_to(&led_to)?;
        }
        Ok(every.first_left_out_at)
    }

    fn each_end_record_followed(&mut self) -> Result<(), InputError> {
        let last = LastEndRecord::of(self.archive)?;
        let end_records_are_met_as_headers =
            last.is_too_far_from_the_end_of(self.archive) && self.starts_as_an_archive()?;
        self.the_last_misleads = self.does_the_last_mislead(&last)?;
        self.has_a_zip64_record |= last.zip64_record_without_its_mark.is_some();
        if let Some(at) = last.leads_outside_the_file_at {
            self.left_out(at);
        }
        if let Some(unmarked) = &last.zip64_record_without_its_mark {
            self.each_way_followed(unmarked, None)?;
        }
        let mut next = self.marked.end_records.next_from(0)?;
        let mut next_wide = self.marked.zip64_records.next_from(0)?;
        let mut wide_before: Option<EndOfADirectory> = None;
        loop {
            match (next, next_wide) {
                (end_record_at, Some(at)) if end_record_at.is_none_or(|next| at < next) => {
                    if let Some(before) = wide_before.take() {
                        self.followed_where_it_stands(&before)?;
                    }
                    wide_before = EndOfADirectory::told_by_a_zip64_record(self.archive, at, &last)?;
                    next_wide = self.marked.zip64_records.next_from(at.saturating_add(1))?;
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
                    } else if self.is_cut_short_where_one_is_taken(at) {
                        self.left_out(at);
                    }
                    next = self.marked.end_records.next_from(at.saturating_add(1))?;
                }
                (None, _) => break,
            }
        }
        if let Some(before) = wide_before {
            self.followed_where_it_stands(&before)?;
        }
        Ok(())
    }

    fn is_cut_short_where_one_is_taken(&self, at: u64) -> bool {
        let length = self.archive.length();
        let in_whole_blocks = length.saturating_sub(length % BLOCK_SEARCHED_FROM_ITS_LAST_BYTE);
        at < in_whole_blocks && at.saturating_add(END_RECORD_LENGTH) > length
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
            if starts_at < told.at
                && self.records_end_at(starts_at)? == Some(told.at)
                && self.carried.member_holding(starts_at)?.is_none()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn records_end_at(&mut self, starts_at: u64) -> Result<Option<u64>, InputError> {
        if let Some((_, ends_at)) = self.walked.filter(|(from, _)| *from == starts_at) {
            return Ok(Some(ends_at));
        }
        let mut at = starts_at;
        while let Some(fixed) = self.records.read::<46>(at)?
            && fixed.starts_with(CENTRAL_RECORD_MAGIC)
        {
            let length = central_record_length(&Fields::of(&fixed));
            let Some(left) = self.left_for_walks.checked_sub(length) else {
                return Ok(None);
            };
            self.left_for_walks = left;
            charge_a_structure(self.archive)?;
            at = at.saturating_add(length);
        }
        self.walked = Some((starts_at, at));
        Ok(Some(at))
    }

    fn end_record_read_as_a_header(&mut self, at: u64) -> Result<(), InputError> {
        charge_a_structure(self.archive)?;
        if let Some(header) = self.headers.read::<30>(at)? {
            let local = Fields::of(&header);
            let data_at = data_of_a_header_at(at, &local);
            for told in self.sizes_a_header_tells(at, &local)? {
                let read = ReadAsTold {
                    method: local.u16_at(8),
                    packed: told.compressed,
                    real: told.real,
                    flags: local.u16_at(6),
                };
                let content = ToldOfItsContent {
                    check: Some(local.u32_at(14)),
                    real_size: told.real,
                    modified_at: [local.u16_at(10); 2],
                    is_understood: is_understood_with(local.u16_at(6)),
                };
                self.handed_on(data_at, read, content, IfItFails::NothingIsNamed);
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

    fn followed_where_it_stands(&mut self, wide: &EndOfADirectory) -> Result<(), InputError> {
        let record = wide.at..wide.at.saturating_add(ZIP64_END_RECORD_LENGTH);
        let copy = self.carried.as_it_stands_around(&record)?;
        self.each_way_followed(wide, copy.as_ref())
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
            self.also_from.push(way);
            while let Some(way) = self.also_from.pop() {
                if self.followed.insert(way) {
                    self.records_from(&way, copy)?;
                }
            }
        }
        Ok(())
    }

    fn ways_to(&mut self, end: &EndOfADirectory) -> Result<WaysTo, InputError> {
        let said = end.said_to_start_at;
        let by_its_length = end.directory_by_its_length();
        let mut ways = WaysTo::default();
        ways.note(Way::WhereItIsSaidToBe, said, 0);
        if end.is_told_by_the_last {
            ways.note(Way::WhereTheLastSaysItIs, said, 0);
        }
        if let Some(starts_at) = by_its_length {
            let base = starts_at.wrapping_sub(said);
            if end.is_told_by_the_last {
                ways.note(Way::ByTheLengthOfTheLast, starts_at, base);
                ways.note(Way::ByTheLengthOfTheLastWithPlacesOutright, starts_at, 0);
                if matches!(end.looked_for_from, LookedForFrom::WhereItIsSaidToBe) {
                    let way = Way::ByTheLengthOfTheLastZip64Record;
                    ways.note(way, starts_at, base);
                    ways.note(way, starts_at, 0);
                }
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
        if let Some(first) = self.marked.first_header_at {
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
        if let Some(found) = self.next_marks.next_from(self.archive, looked_for_from)? {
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
            for told in self.each_way_told_at(at, &central, base)?.ways {
                charge_a_structure(self.archive)?;
                let header = match self.place_in_the_file(told.local_header_at) {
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
            if !fixed.starts_with(CENTRAL_RECORD_MAGIC) {
                let is_taken_for_one = way.ways.hold_any_of(Ways::GOING_ON_PAST_OTHER_MARKS)
                    && (MARKS_TAKEN_FOR_A_RECORDS
                        .iter()
                        .any(|mark| fixed.starts_with(mark))
                        || (way.ways.hold_any_of(Ways::GOING_ON_PAST_END_RECORDS)
                            && fixed.starts_with(END_RECORD_MAGIC)));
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
            let record = RecordRead { at, fixed };
            let around = copy.filter(|copy| copy.start <= at && ends_at <= copy.end);
            let leads_to_a_header = self.each_reading_of(&record, way, around)?;
            if let Some(led_to) = self.led_to.as_mut().filter(|_| leads_to_a_header) {
                led_to.note(at);
            }
            if let Some(also_at) = self.where_a_full_zip64_field_leads(&record, ends_at)? {
                self.also_from.push(Followed {
                    starts_at: also_at,
                    ..*way
                });
            }
            at = ends_at;
        }
        Ok(())
    }

    fn where_a_full_zip64_field_leads(
        &mut self,
        record: &RecordRead,
        next_at: u64,
    ) -> Result<Option<u64>, InputError> {
        let central = Fields::of(&record.fixed);
        let extra_at = record
            .at
            .saturating_add(CENTRAL_HEADER_LENGTH)
            .saturating_add(u64::from(central.u16_at(28)));
        let Some(extra) = self.records.held(extra_at, u64::from(central.u16_at(30)))? else {
            return Ok(None);
        };
        let Some(also_at) = place_after_a_field_taken_for_a_full_one(extra, next_at) else {
            return Ok(None);
        };
        charge_a_structure(self.archive)?;
        let mark = read_within(self.archive, also_at, CENTRAL_RECORD_MAGIC.length())?;
        Ok((mark.as_deref() == Some(CENTRAL_RECORD_MAGIC)).then_some(also_at))
    }

    fn each_reading_of(
        &mut self,
        record: &RecordRead,
        way: &Followed,
        copy: Option<&Range<u64>>,
    ) -> Result<bool, InputError> {
        let central = Fields::of(&record.fixed);
        let told = self.each_way_told_at(record.at, &central, way.base)?;
        if way.ways.hold_any_of(Ways::LEADING_WHEREVER_A_RECORD_SAYS)
            && record.fixed.starts_with(CENTRAL_RECORD_MAGIC)
            && self.leads_outside_the_file(&told, way.base)
        {
            self.left_out(record.at);
        }
        let mut leads_to_a_header = false;
        for told in told.ways {
            let Some(place) = self.place_in_the_file(told.local_header_at) else {
                continue;
            };
            leads_to_a_header |= self.member_read_at(place, &central, told, way, copy)?;
        }
        Ok(leads_to_a_header)
    }

    fn leads_outside_the_file(&self, told: &EachWayTold, base: u64) -> bool {
        let length = self.archive.length();
        told.farthest_place_taken_in_turn
            .saturating_add(LOCAL_HEADER_LENGTH)
            > length
            || (!is_negative(base)
                && told
                    .ways
                    .iter()
                    .any(|way| way.local_header_at.wrapping_neg().wrapping_sub(1) < length))
    }

    fn charge_for_the_fields_of(&self, told: &EachWayTold) -> Result<(), InputError> {
        self.archive.work().charge_within_the_budget(
            told.fields_looked_at
                .saturating_mul(UNITS_FOR_A_ZIP64_FIELD),
        )
    }

    fn each_way_told_at(
        &mut self,
        record_at: u64,
        central: &Fields<'_>,
        base: u64,
    ) -> Result<EachWayTold, InputError> {
        let how = HowFieldsAreRead {
            places_count_from: base,
            left_untold_before: self.left_untold,
            archive_has_a_zip64_record: self.has_a_zip64_record,
        };
        let told = each_way_a_central_record_tells(self.archive, record_at, central, how)?;
        self.charge_for_the_fields_of(&told)?;
        self.left_untold_now = self.left_untold_now.and(told.left_untold);
        Ok(told)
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
        told: ReadByOneWay,
        way: &Followed,
        copy: Option<&Range<u64>>,
    ) -> Result<bool, InputError> {
        charge_a_structure(self.archive)?;
        let Some(header) = self.headers.read::<30>(place)? else {
            return Ok(false);
        };
        let is_marked = header.starts_with(LOCAL_HEADER_MAGIC);
        if !is_marked && !way.ways.hold_any_of(Ways::TAKEN_WITHOUT_A_HEADERS_MARK) {
            return Ok(false);
        }
        let local = Fields::of(&header);
        let data_at = data_of_a_header_at(place, &local);
        self.led_to_an_encrypted_member |= central.u16_at(8) & ENCRYPTED != 0;
        let by_its_record = ReadAsTold {
            method: central.u16_at(10),
            packed: told.compressed,
            real: told.real,
            flags: central.u16_at(8),
        };
        let mut read_as = vec![by_its_record];
        if is_marked {
            self.note_as_made(place, data_at, &local)?;
            if way.ways.hold_any_of(Ways::READING_AS_THE_HEADER_TELLS) {
                read_as = self.as_its_header_and_its_record_tell(place, &local, by_its_record)?;
                for _ in 1..read_as.len() {
                    charge_a_structure(self.archive)?;
                }
            }
        }
        let ends_at = read_as
            .iter()
            .map(|read| data_at.saturating_add(read.packed))
            .max()
            .unwrap_or(data_at);
        if is_marked && copy.is_some_and(|copy| copy.start <= place && ends_at <= copy.end) {
            return Ok(true);
        }
        let if_it_fails = if way.ways.hold_any_of(Ways::GOING_ON_PAST_DAMAGE) && is_marked {
            IfItFails::TheFileIsNamed
        } else {
            IfItFails::NothingIsNamed
        };
        let beside = is_marked.then_some(&local);
        for read in read_as {
            self.with_each_content_told(data_at, read, central, beside, if_it_fails)?;
        }
        Ok(is_marked)
    }

    fn with_each_content_told(
        &mut self,
        data_at: u64,
        read: ReadAsTold,
        central: &Fields<'_>,
        beside: Option<&Fields<'_>>,
        if_it_fails: IfItFails,
    ) -> Result<(), InputError> {
        let by_its_record = ToldOfItsContent {
            check: Some(central.u32_at(16)),
            real_size: read.real,
            modified_at: [
                central.u16_at(12),
                beside.map_or_else(|| central.u16_at(12), |local| local.u16_at(10)),
            ],
            is_understood: is_understood_with(central.u16_at(8)),
        };
        if !read.is_encrypted() {
            self.handed_on(data_at, read, by_its_record, if_it_fails);
            return Ok(());
        }
        if tells_of_a_member(central) {
            self.handed_on(data_at, read, by_its_record, if_it_fails);
        } else if beside
            .is_none_or(|local| (read.method, read.flags) != (local.u16_at(8), local.u16_at(6)))
        {
            return Ok(());
        }
        if let Some(local) = beside {
            for told in self.statements_beside(data_at, read, local)? {
                self.handed_on(data_at, read, told, if_it_fails);
            }
        }
        Ok(())
    }

    fn statements_beside(
        &self,
        data_at: u64,
        read: ReadAsTold,
        local: &Fields<'_>,
    ) -> Result<Vec<ToldOfItsContent>, InputError> {
        if read.packed == 0 {
            return Ok(Vec::new());
        }
        Ok(every_statement_beside(self.archive, data_at, read, local)?
            .each()
            .iter()
            .filter(|told| told.tells_more_than_a_length())
            .copied()
            .collect())
    }

    fn note_as_made(
        &mut self,
        place: u64,
        data_at: u64,
        local: &Fields<'_>,
    ) -> Result<(), InputError> {
        let read = self.read.first_from(place);
        let read = match read.filter(|(at, _)| *at == place) {
            None | Some((_, HowRead::NamedAsLeftOut)) => return Ok(()),
            Some((
                _,
                HowRead::As {
                    sizes,
                    method,
                    flags,
                },
            )) => ReadAsTold {
                method,
                packed: sizes.compressed,
                real: sizes.real,
                flags,
            },
            Some((_, HowRead::AsItsLocalHeaderTells)) => ReadAsTold {
                method: local.u16_at(8),
                packed: u64::from(local.u32_at(18)),
                real: u64::from(local.u32_at(22)),
                flags: local.u16_at(6),
            },
        };
        let read = ReadAsTold {
            packed: self.packed_in_the_file(data_at, read.packed),
            ..read
        };
        let archive = self.archive;
        self.made.note(data_at, read, || {
            every_statement_beside(archive, data_at, read, local)
        })
    }

    fn as_its_header_and_its_record_tell(
        &mut self,
        place: u64,
        local: &Fields<'_>,
        by_its_record: ReadAsTold,
    ) -> Result<Vec<ReadAsTold>, InputError> {
        let method = local.u16_at(8);
        let flags = local.u16_at(6);
        let mut sizes = vec![(Packed::To(by_its_record.packed), by_its_record.real)];
        let mut lengths_of_content = Vec::new();
        for told in self.sizes_a_header_tells(place, local)? {
            sizes.push((Packed::To(told.compressed), told.real));
            if method == STORED && told.compressed != told.real {
                lengths_of_content.push((Packed::AsLongAsItsContent, told.real));
            }
        }
        sizes.append(&mut lengths_of_content);
        let mut read_as: Vec<ReadAsTold> = Vec::new();
        for (packed, real) in sizes {
            for method in [by_its_record.method, method] {
                for flags in [by_its_record.flags, flags] {
                    let read = ReadAsTold {
                        method,
                        packed: packed.length(real, flags),
                        real,
                        flags,
                    };
                    if read_as.last() != Some(&read) {
                        read_as.push(read);
                    }
                }
            }
        }
        Ok(read_as)
    }

    fn sizes_a_header_tells(
        &mut self,
        place: u64,
        local: &Fields<'_>,
    ) -> Result<Vec<ReadByOneWay>, InputError> {
        if a_local_header_asks(local, self.left_untold) {
            let extra_length = u64::from(local.u16_at(28));
            let Some(left) = self.left_for_records.checked_sub(extra_length) else {
                self.left_out(place);
                return Ok(Vec::new());
            };
            self.left_for_records = left;
            charge_searched(self.archive, extra_length)?;
        }
        let told = each_way_a_local_header_tells(self.archive, place, local, self.left_untold)?;
        self.charge_for_the_fields_of(&told)?;
        self.left_untold_now = self.left_untold_now.and(told.left_untold);
        let told = told.ways;
        for _ in 1..told.len() {
            charge_a_structure(self.archive)?;
        }
        Ok(told)
    }

    fn packed_in_the_file(&self, data_at: u64, packed: u64) -> u64 {
        packed.min(self.archive.length().saturating_sub(data_at))
    }

    fn handed_on(
        &mut self,
        data_at: u64,
        read: ReadAsTold,
        content: ToldOfItsContent,
        if_it_fails: IfItFails,
    ) {
        let packed = self.packed_in_the_file(data_at, read.packed);
        let reading = Reading::of(data_at, read, packed, Judgement::of(read, content));
        let of_its_bytes = if read.method == STORED {
            ReadAsTold {
                packed,
                real: read.length_as_it_lies(packed),
                ..read
            }
        } else {
            ReadAsTold { packed, ..read }
        };
        self.handed_on_once(reading, of_its_bytes, content, if_it_fails);
        if read.is_stored_yet_grows() && packed == read.packed {
            self.handed_on_once(
                reading.decoded_though_stored(),
                read,
                content,
                IfItFails::NothingIsNamed,
            );
        }
    }

    fn handed_on_once(
        &mut self,
        reading: Reading,
        read: ReadAsTold,
        content: ToldOfItsContent,
        if_it_fails: IfItFails,
    ) {
        if read.packed == 0 || !self.made.is_new(reading, if_it_fails) {
            return;
        }
        let Some(left) = self.left_for_packed_bytes.checked_sub(read.packed) else {
            self.left_out(reading.data_at);
            return;
        };
        self.left_for_packed_bytes = left;
        let member = ListedMember {
            starts_at: reading.data_at,
            length: read.packed,
            told: ToldByItsListing {
                compressed_size: read.packed,
                real_size: read.real,
                method: read.method,
                contents: Rc::from([content]),
                read_as: ReadAs::DataAlone {
                    flags: read.flags,
                    if_it_fails,
                },
            },
        };
        if !read.is_encrypted() {
            (self.not_made)(member);
        } else if !self.encrypted.takes_in(member) {
            self.left_out(reading.data_at);
        }
    }

    fn left_out(&mut self, at: u64) {
        self.first_left_out_at.get_or_insert(at);
    }
}

fn every_statement_beside(
    archive: &Object<'_>,
    data_at: u64,
    read: ReadAsTold,
    local: &Fields<'_>,
) -> Result<EveryStatement, InputError> {
    charge_a_structure(archive)?;
    let data = DataOfAMember {
        at: data_at,
        packed: read.packed,
        real: read.real,
    };
    EveryStatement::in_its_header_and_behind_its_data(local, data, archive)
}

fn tells_of_a_member(central: &Fields<'_>) -> bool {
    central.u32_at(0).to_le_bytes() == *CENTRAL_RECORD_MAGIC
        || [16, 20].iter().any(|field| central.u32_at(*field) != 0)
}

#[derive(Clone, Copy)]
enum Packed {
    To(u64),
    AsLongAsItsContent,
}

impl Packed {
    const fn length(self, real: u64, flags: u16) -> u64 {
        match self {
            Self::To(packed) => packed,
            Self::AsLongAsItsContent if flags & ENCRYPTED != 0 => {
                real.saturating_add(ENCRYPTION_HEADER_LENGTH)
            }
            Self::AsLongAsItsContent => real,
        }
    }
}

struct RecordRead {
    at: u64,
    fixed: [u8; 46],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReadAsTold {
    pub method: u16,
    pub packed: u64,
    pub real: u64,
    pub flags: u16,
}

impl ReadAsTold {
    pub const fn is_encrypted(self) -> bool {
        self.flags & ENCRYPTED != 0
    }

    const fn is_stored_yet_grows(self) -> bool {
        self.method == STORED && self.real > self.length_as_it_lies(self.packed)
    }

    const fn length_as_it_lies(self, packed: u64) -> u64 {
        if self.is_encrypted() {
            packed.saturating_sub(ENCRYPTION_HEADER_LENGTH)
        } else {
            packed
        }
    }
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
    leads_outside_the_file_at: Option<u64>,
}

impl LastEndRecord {
    fn of(archive: &Object<'_>) -> Result<Self, InputError> {
        let mut last = Self {
            at: last_end_record(archive)?.map(|end_record| end_record.at),
            zip64_records_at: [None; 2],
            zip64_record_without_its_mark: None,
            leads_outside_the_file_at: None,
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
        let is_told_of = locator.starts_with(ZIP64_END_LOCATOR_MAGIC);
        if is_told_of && record.is_empty() {
            last.leads_outside_the_file_at = Some(locator_at);
        }
        if !record.is_empty() && (is_told_of || ends_at == Some(locator_at)) {
            last.zip64_records_at = [Some(told_at), last.zip64_records_at[1]];
            if !record.starts_with(ZIP64_END_RECORD_MAGIC) {
                last.zip64_record_without_its_mark =
                    EndOfADirectory::told_by_a_zip64_record(archive, told_at, &last)?;
            }
        }
        for at in last.zip64_records_at.into_iter().flatten() {
            let record = read_within(archive, at, ZIP64_END_RECORD_LENGTH)?.unwrap_or_default();
            if record.starts_with(ZIP64_END_RECORD_MAGIC)
                && Fields::of(&record).u64_at(48) > archive.length()
            {
                last.leads_outside_the_file_at = Some(at);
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
