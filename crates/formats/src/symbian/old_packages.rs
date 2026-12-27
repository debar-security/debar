use std::collections::VecDeque;
use std::ops::RangeInclusive;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::everything_in;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::gaps::{Gaps, holds_more_than_padding, scanned_by_debar_alone, what_follows};
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, PartSource};
use crate::object::Object;
use crate::symbian::carried_files::{
    counts_as_read, scanned_and_unpacked_where_whole, unpacked_as_the_format_defines,
    unread_scanned,
};
use crate::symbian::old_records::{Header, Words, window};

const FILE: u32 = 0;
const FILE_FOR_EACH_LANGUAGE: u32 = 1;
const OPTIONS: u32 = 2;
const CONDITION: u32 = 3;
const OTHER_CONDITION: u32 = 4;
const OTHERWISE: u32 = 5;
const END_OF_THE_CONDITION: u32 = 6;
const LONGEST_NAME_BYTES: u64 = 1024;
const FOR_PRIVATE_USE: RangeInclusive<char> = '\u{e000}'..='\u{f8ff}';
const GREATEST_LANGUAGE: u16 = 0x0fff;
const BYTES_OF_A_LANGUAGE: u64 = 2;
const BYTES_OF_A_CAPABILITY: u64 = 8;
const MOST_BYTES_BEFORE_CERTIFICATES: u64 = 3;
const READ_FOR_A_UNIT: u64 = 4;
const REQUIRED_PACKAGE_BYTES: u64 = 12;
const BYTES_AFTER_THE_OPTIONS: u64 = 16;
const WORDS_BEFORE_THE_LENGTHS: u16 = 6;
const BYTES_OF_A_NAMED_TYPE: u64 = 8;
const FILES_READ_AT_ONCE: u16 = 64;

struct StoredFile {
    data: ObjectWindow,
    declared_length: Option<u64>,
    is_packed: bool,
}

impl StoredFile {
    fn says_two_lengths_of_what_is_not_packed(&self) -> bool {
        !self.is_packed
            && self
                .declared_length
                .is_some_and(|declared| declared != self.data.length)
    }

    fn is_empty_but_says_where_or_how_long(&self, object: &Object<'_>) -> bool {
        self.data.length == 0
            && (self.data.offset > object.length()
                || self.declared_length.is_some_and(|declared| declared > 0))
    }

    fn contradicts_itself(&self, object: &Object<'_>) -> bool {
        self.says_two_lengths_of_what_is_not_packed()
            || self.is_empty_but_says_where_or_how_long(object)
    }
}

struct FilesOfARecord<'o> {
    lengths: Words<'o>,
    places: Words<'o>,
    declared_lengths: Option<Words<'o>>,
    left: u16,
    are_packed: bool,
    read: VecDeque<StoredFile>,
}

impl FilesOfARecord<'_> {
    fn next(&mut self) -> Result<Option<StoredFile>, InputError> {
        if self.read.is_empty() {
            self.read_more()?;
        }
        Ok(self.read.pop_front())
    }

    fn read_more(&mut self) -> Result<(), InputError> {
        let count = self.left.min(FILES_READ_AT_ONCE);
        if count == 0 {
            return Ok(());
        }
        self.left = self.left.saturating_sub(count);
        let lengths = self.lengths.several(count)?.unwrap_or_default();
        let places = self.places.several(count)?.unwrap_or_default();
        let declared_lengths = match &mut self.declared_lengths {
            Some(declared) => declared.several(count)?.unwrap_or_default(),
            None => Vec::new(),
        };
        let mut declared_lengths = declared_lengths.into_iter().map(u64::from);
        let are_packed = self.are_packed;
        self.read.extend(
            lengths
                .iter()
                .zip(places)
                .map(|(length, place)| StoredFile {
                    data: window(*length, place),
                    declared_length: declared_lengths.next(),
                    is_packed: are_packed,
                }),
        );
        Ok(())
    }
}

enum Carried<'o> {
    Files(Box<FilesOfARecord<'o>>),
    NeedsNoReading(ObjectWindow),
}

struct Records<'o> {
    object: Object<'o>,
    header: Header,
    words: Words<'o>,
    left: u16,
    last_read: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterTheRecord {
    AnotherMayFollow,
    NoneCanBeRead,
}

impl<'o> Records<'o> {
    fn of(object: Object<'o>, header: Header) -> Self {
        Self {
            words: Words::from(object.clone(), header.records_at),
            object,
            left: header.files,
            last_read: None,
            header,
        }
    }

    fn names_read(&self, at: u64, context: &ModuleContext) -> Result<(), ModuleError> {
        if at < self.header.end() {
            return Ok(());
        }
        let mut words = Words::from(self.object.clone(), at);
        let languages = self.header.languages;
        let (Some(lengths), Some(places)) = (words.several(languages)?, words.several(languages)?)
        else {
            return Ok(());
        };
        let mut each_is_a_name = true;
        for (length, place) in lengths.iter().zip(places) {
            each_is_a_name &= name_read(&self.object, window(*length, place), context)?;
        }
        if each_is_a_name {
            counts_as_read(
                ObjectWindow {
                    offset: at,
                    length: words.at().saturating_sub(at),
                },
                context,
            );
        }
        Ok(())
    }

    fn languages_read(&self, context: &ModuleContext) -> Result<(), ModuleError> {
        let table = ObjectWindow {
            offset: self.header.languages_at,
            length: u64::from(self.header.languages).saturating_mul(BYTES_OF_A_LANGUAGE),
        };
        self.object
            .work()
            .charge_within_the_budget(table.length.div_ceil(READ_FOR_A_UNIT))?;
        let holds_languages =
            read_within(&self.object, table.offset, table.length)?.is_some_and(|table| {
                table
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .all(|language| u16::from_le_bytes(*language) <= GREATEST_LANGUAGE)
            });
        if holds_languages {
            counts_as_read(table, context);
        }
        Ok(())
    }

    fn tables_read(
        &self,
        carried: &mut Option<Carried<'o>>,
        context: &ModuleContext,
    ) -> Result<(), ModuleError> {
        let header = &self.header;
        counts_as_read(
            ObjectWindow {
                offset: 0,
                length: header.end(),
            },
            context,
        );
        self.languages_read(context)?;
        self.names_read(header.names_at, context)?;
        if !header.is_of_the_first_version() && header.capabilities > 0 {
            *carried = Some(Carried::NeedsNoReading(ObjectWindow {
                offset: header.capabilities_at,
                length: u64::from(header.capabilities).saturating_mul(BYTES_OF_A_CAPABILITY),
            }));
        }
        let each = REQUIRED_PACKAGE_BYTES
            .saturating_add(u64::from(header.languages).saturating_mul(BYTES_OF_A_NAMED_TYPE));
        for place in 0..u64::from(header.required_packages) {
            let at = header
                .required_packages_at
                .saturating_add(place.saturating_mul(each));
            if at.saturating_add(each) > self.object.length() {
                break;
            }
            counts_as_read(
                ObjectWindow {
                    offset: at,
                    length: REQUIRED_PACKAGE_BYTES,
                },
                context,
            );
            self.names_read(at.saturating_add(REQUIRED_PACKAGE_BYTES), context)?;
        }
        Ok(())
    }

    fn next(
        &mut self,
        carried: &mut Option<Carried<'o>>,
        context: &ModuleContext,
    ) -> Result<AfterTheRecord, ModuleError> {
        if self.header.languages == 0 {
            return Ok(AfterTheRecord::NoneCanBeRead);
        }
        let after = self.read_one(carried, context)?;
        if after == AfterTheRecord::AnotherMayFollow {
            self.left = self.left.saturating_sub(1);
        }
        Ok(after)
    }

    fn read_one(
        &mut self,
        carried: &mut Option<Carried<'o>>,
        context: &ModuleContext,
    ) -> Result<AfterTheRecord, ModuleError> {
        let starts_at = self.words.at();
        let Some(kind) = self.words.next()? else {
            return Ok(AfterTheRecord::NoneCanBeRead);
        };
        self.last_read = Some(kind);
        let read_since = |starts_at: u64, words: &Words<'_>| {
            counts_as_read(
                ObjectWindow {
                    offset: starts_at,
                    length: words.at().saturating_sub(starts_at),
                },
                context,
            );
        };
        match kind {
            FILE | FILE_FOR_EACH_LANGUAGE => {
                let count = if kind == FILE {
                    1
                } else {
                    self.header.languages
                };
                let after = self.files_read(count, carried, context)?;
                if after == AfterTheRecord::AnotherMayFollow {
                    read_since(starts_at, &self.words);
                }
                Ok(after)
            }
            OPTIONS => {
                let Some(count) = self.words.next()? else {
                    return Ok(AfterTheRecord::NoneCanBeRead);
                };
                read_since(starts_at, &self.words);
                let each = u64::from(self.header.languages).saturating_mul(BYTES_OF_A_NAMED_TYPE);
                let length = u64::from(count).saturating_mul(each);
                if length > self.object.length() {
                    return Ok(AfterTheRecord::NoneCanBeRead);
                }
                for place in 0..u64::from(count) {
                    let at = self.words.at().saturating_add(place.saturating_mul(each));
                    self.names_read(at, context)?;
                }
                self.words.skip(length);
                let chosen_at = self.words.at();
                self.words.skip(BYTES_AFTER_THE_OPTIONS);
                read_since(chosen_at, &self.words);
                Ok(AfterTheRecord::AnotherMayFollow)
            }
            CONDITION | OTHER_CONDITION => {
                let Some(length) = self.words.next()? else {
                    return Ok(AfterTheRecord::NoneCanBeRead);
                };
                read_since(starts_at, &self.words);
                let condition = ObjectWindow {
                    offset: self.words.at(),
                    length: u64::from(length),
                };
                if condition.end() > self.object.length() {
                    return Ok(AfterTheRecord::NoneCanBeRead);
                }
                self.words.skip(condition.length);
                *carried = Some(Carried::NeedsNoReading(condition));
                Ok(AfterTheRecord::AnotherMayFollow)
            }
            OTHERWISE | END_OF_THE_CONDITION => {
                read_since(starts_at, &self.words);
                Ok(AfterTheRecord::AnotherMayFollow)
            }
            _ => Ok(AfterTheRecord::NoneCanBeRead),
        }
    }

    fn files_read(
        &mut self,
        count: u16,
        carried: &mut Option<Carried<'o>>,
        context: &ModuleContext,
    ) -> Result<AfterTheRecord, ModuleError> {
        let (Some(words), Some(lengths), Some(places)) = (
            self.words.several(WORDS_BEFORE_THE_LENGTHS)?,
            self.words.passed_over(count),
            self.words.passed_over(count),
        ) else {
            return Ok(AfterTheRecord::NoneCanBeRead);
        };
        if let [_, _, source_length, source_at, target_length, target_at] = words.as_slice() {
            name_read(&self.object, window(*source_length, *source_at), context)?;
            name_read(&self.object, window(*target_length, *target_at), context)?;
        }
        let are_packed = self.header.files_are_packed() && !self.header.is_of_the_first_version();
        let mut declared_lengths = None;
        if !self.header.is_of_the_first_version() {
            let (Some(declared), Some(named_type)) =
                (self.words.passed_over(count), self.words.several(2)?)
            else {
                return Ok(AfterTheRecord::NoneCanBeRead);
            };
            if let [length, place] = named_type.as_slice() {
                name_read(&self.object, window(*length, *place), context)?;
            }
            declared_lengths = Some(declared);
        }
        *carried = Some(Carried::Files(Box::new(FilesOfARecord {
            lengths,
            places,
            declared_lengths,
            left: count,
            are_packed,
            read: VecDeque::new(),
        })));
        Ok(AfterTheRecord::AnotherMayFollow)
    }
}

fn name_read(
    object: &Object<'_>,
    name: ObjectWindow,
    context: &ModuleContext,
) -> Result<bool, ModuleError> {
    if name.length > LONGEST_NAME_BYTES || name.end() > object.length() {
        return Ok(false);
    }
    object
        .work()
        .charge_within_the_budget(name.length.div_ceil(READ_FOR_A_UNIT))?;
    let is_a_name = read_within(object, name.offset, name.length)?
        .is_some_and(|name| is_text_of_one_byte(&name) || is_text_in_utf_16(&name));
    if is_a_name {
        counts_as_read(name, context);
    }
    Ok(is_a_name)
}

fn is_text_of_one_byte(name: &[u8]) -> bool {
    name.iter()
        .all(|byte| !byte.is_ascii_control() || byte.is_ascii_whitespace())
}

fn is_text_in_utf_16(name: &[u8]) -> bool {
    let (units, left) = name.as_chunks::<2>();
    left.is_empty()
        && char::decode_utf16(units.iter().map(|unit| u16::from_le_bytes(*unit))).all(|character| {
            character.is_ok_and(|character| {
                !FOR_PRIVATE_USE.contains(&character)
                    && (!character.is_control() || character.is_ascii_whitespace())
            })
        })
}

pub fn nothing_is_left_unread(
    object: &Object<'_>,
    header: Header,
    context: &ModuleContext,
) -> Result<bool, ModuleError> {
    if !header.is_read_alike() {
        return Ok(false);
    }
    let mut records = Records::of(object.clone(), header);
    let mut carried = None;
    records.tables_read(&mut carried, context)?;
    while records.left > 0 {
        if matches!(records.last_read, Some(FILE_FOR_EACH_LANGUAGE | OPTIONS))
            || records.next(&mut carried, context)? == AfterTheRecord::NoneCanBeRead
        {
            return Ok(false);
        }
        let short_counts_as_read = |window: ObjectWindow| {
            if window.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
                counts_as_read(window, context);
            }
        };
        match carried.take() {
            Some(Carried::Files(mut files)) => {
                while let Some(file) = files.next()? {
                    if file.contradicts_itself(object) {
                        return Ok(false);
                    }
                    short_counts_as_read(file.data);
                }
            }
            Some(Carried::NeedsNoReading(table)) => short_counts_as_read(table),
            None => {}
        }
    }
    if records.last_read == Some(FILE_FOR_EACH_LANGUAGE) {
        return Ok(false);
    }
    let mut gaps = Gaps::in_the_window(everything_in(object));
    while let Some(gap) = gaps.next(context)? {
        if holds_more_than_padding(object, gap)? {
            return Ok(false);
        }
        counts_as_read(gap, context);
    }
    Ok(true)
}

enum Step {
    Files,
    Unread(Gaps),
}

pub struct OldPackage<'o> {
    object: Object<'o>,
    records: Option<Records<'o>>,
    carried: Option<Carried<'o>>,
    handed_on: Option<ObjectWindow>,
    step: Step,
}

impl<'o> OldPackage<'o> {
    pub fn opened(object: Object<'o>, context: &mut ModuleContext) -> Result<Self, ModuleError> {
        let records = Header::of(&object)?.map(|header| Records::of(object.clone(), header));
        let mut carried = None;
        if let Some(records) = &records {
            records.tables_read(&mut carried, context)?;
        } else {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(Self {
            object,
            records,
            carried,
            handed_on: None,
            step: Step::Files,
        })
    }

    fn next_file(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match self.carried.take() {
            Some(Carried::Files(mut files)) => {
                let Some(file) = files.next()? else {
                    return Ok(None);
                };
                self.carried = Some(Carried::Files(files));
                return self.file_scanned(&file, context);
            }
            Some(Carried::NeedsNoReading(table)) => return self.table_scanned(table, context),
            None => {}
        }
        let Some(records) = &mut self.records else {
            self.step = self.after_the_files();
            return Ok(None);
        };
        if records.left == 0 {
            self.step = self.after_the_files();
        } else if records.next(&mut self.carried, context)? == AfterTheRecord::NoneCanBeRead {
            context.reached_silently(Limit::DamagedStructure);
            self.step = self.after_the_files();
        }
        Ok(None)
    }

    fn after_the_files(&self) -> Step {
        Step::Unread(Gaps::in_the_window(everything_in(&self.object)))
    }

    fn table_scanned(
        &mut self,
        table: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if table.end() > self.object.length() {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(None);
        }
        if table.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            counts_as_read(table, context);
            return Ok(None);
        }
        self.handed_on = Some(table);
        scanned_and_unpacked_where_whole(&self.object, table, context).map(Some)
    }

    fn file_scanned(
        &mut self,
        file: &StoredFile,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if file.contradicts_itself(&self.object) {
            context.reached_silently(Limit::DamagedStructure);
        }
        let held = self.object.length().saturating_sub(file.data.offset);
        let data = ObjectWindow {
            offset: file.data.offset,
            length: file.data.length.min(held),
        };
        if data.length < file.data.length {
            context.reached_silently(Limit::DamagedStructure);
        }
        if data.length == 0 {
            return Ok(None);
        }
        if data.length <= LARGEST_OBJECT_LEFT_UNSCANNED && !file.is_packed {
            counts_as_read(data, context);
            return Ok(None);
        }
        self.handed_on = Some(data);
        if file.says_two_lengths_of_what_is_not_packed() {
            return unread_scanned(&self.object, data, context).map(Some);
        }
        if !file.is_packed {
            return Ok(Some(scanned_by_debar_alone(data)));
        }
        unpacked_as_the_format_defines(&self.object, data, file.declared_length, context).map(Some)
    }

    fn unread_scanned(
        &mut self,
        gap: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if gap.length <= LARGEST_OBJECT_LEFT_UNSCANNED
            || !holds_more_than_padding(&self.object, gap)?
        {
            counts_as_read(gap, context);
            return Ok(None);
        }
        self.handed_on = Some(gap);
        let Some(certificates_at) = self.certificates_that_start(gap) else {
            context.reached_silently(Limit::DamagedStructure);
            return unread_scanned(&self.object, gap, context).map(Some);
        };
        counts_as_read(
            ObjectWindow {
                offset: gap.offset,
                length: certificates_at.saturating_sub(gap.offset),
            },
            context,
        );
        let certificates = what_follows(certificates_at, gap.end());
        scanned_and_unpacked_where_whole(&self.object, certificates, context).map(Some)
    }

    fn certificates_that_start(&self, gap: ObjectWindow) -> Option<u64> {
        let header = &self.records.as_ref()?.header;
        [header.certificates_at, header.signature_at]
            .into_iter()
            .find(|at| {
                at.checked_sub(gap.offset)
                    .is_some_and(|before| before <= MOST_BYTES_BEFORE_CERTIFICATES)
            })
    }
}

impl<'o> PartSource<'o> for OldPackage<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(refused) = self.handed_on.take()
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            counts_as_read(refused, context);
        }
        loop {
            let output = match &mut self.step {
                Step::Files => self.next_file(context)?,
                Step::Unread(gaps) => match gaps.next(context)? {
                    Some(gap) => self.unread_scanned(gap, context)?,
                    None => return Ok(None),
                },
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}
