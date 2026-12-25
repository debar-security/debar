use std::collections::VecDeque;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::ObjectBytes;

use crate::accounts::everything_in;
use crate::byte_store::released_unfinished;
use crate::context::{ModuleContext, PartOutcome};
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::symbian::carried_files::{StreamEnd, inflate, inflated_part};
use crate::symbian::old_packages::nothing_is_left_unread;
use crate::symbian::old_records::{HEADER_END_FOR_THE_REFERENCE, Header, NULL_FILE, Words, window};
use crate::symbian::{Form, form_of, is_an_old_package_to_the_reference};

const MOST_LANGUAGES: u16 = 99;
const FILE_RECORD: u32 = 0;
const FILE_RECORD_FOR_EACH_LANGUAGE: u32 = 1;
const OPTIONS: u32 = 2;
const CONDITION: u32 = 3;
const OTHER_CONDITION: u32 = 4;
const WORDS_BEFORE_THE_LENGTHS: u16 = 6;
const ROOM_FOR_A_PACKED_BYTE: u32 = 3;
const BYTES_AFTER_A_FILE_RECORD: u64 = 8;

struct StoredFile {
    data: ObjectWindow,
    length: u32,
    declared_length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Reading,
    Read,
    Finished,
}

pub struct OldPackageAsTheReferenceReads<'o> {
    object: Object<'o>,
    header: Option<Header>,
    words: Words<'o>,
    records_left: u16,
    files: VecDeque<StoredFile>,
    left_something_out: bool,
    has_lost_its_place: bool,
    awaiting_a_file: bool,
    step: Step,
}

impl<'o> OldPackageAsTheReferenceReads<'o> {
    pub fn opened(object: Object<'o>, _: &ModuleContext) -> Result<Self, ModuleError> {
        let header = if is_an_old_package_to_the_reference(&object)?
            && object.length() >= HEADER_END_FOR_THE_REFERENCE
        {
            Header::of(&object)?.filter(|header| {
                (1..=MOST_LANGUAGES).contains(&header.languages)
                    && header
                        .languages_at
                        .saturating_add(u64::from(header.languages).saturating_mul(2))
                        <= object.length()
                    && header.records_at >= HEADER_END_FOR_THE_REFERENCE
            })
        } else {
            None
        };
        Ok(Self {
            words: Words::from(object.clone(), header.map_or(0, |header| header.records_at)),
            records_left: header.map_or(0, |header| header.files),
            left_something_out: header.is_none(),
            has_lost_its_place: header.is_some_and(|header| !header.is_read_alike()),
            object,
            header,
            files: VecDeque::new(),
            awaiting_a_file: false,
            step: Step::Reading,
        })
    }

    fn next_record(&mut self, languages: u16) -> Result<bool, ModuleError> {
        let Some(kind) = self.words.next()? else {
            return Ok(false);
        };
        let skipped = match kind {
            FILE_RECORD => {
                let Some(words) = self.words.several(WORDS_BEFORE_THE_LENGTHS)? else {
                    return Ok(false);
                };
                let (Some(lengths), Some(places), Some(sizes)) = (
                    self.words.several(languages)?,
                    self.words.several(languages)?,
                    self.words.several(languages)?,
                ) else {
                    return Ok(false);
                };
                if words.first() == Some(&NULL_FILE) {
                    self.left_something_out |= lengths.iter().any(|length| *length > 0);
                } else {
                    self.files.extend(lengths.iter().zip(places).zip(sizes).map(
                        |((length, place), size)| StoredFile {
                            data: window(*length, place),
                            length: *length,
                            declared_length: size,
                        },
                    ));
                }
                BYTES_AFTER_A_FILE_RECORD
            }
            FILE_RECORD_FOR_EACH_LANGUAGE => {
                self.has_lost_its_place = true;
                u64::from(languages)
            }
            OPTIONS => {
                let Some(count) = self.words.next()? else {
                    return Ok(false);
                };
                self.has_lost_its_place = true;
                u64::from(count.wrapping_mul(u32::from(languages)).wrapping_mul(8))
            }
            CONDITION | OTHER_CONDITION => {
                let Some(length) = self.words.next()? else {
                    return Ok(false);
                };
                u64::from(length)
            }
            _ => 0,
        };
        self.words.skip(skipped);
        Ok(true)
    }

    fn admits(&self, length: u64, context: &mut ModuleContext) -> bool {
        if self.has_lost_its_place && context.content_the_reference_passes_over_is_scanned() {
            context.room_to_decode().is_none_or(|room| length <= room)
        } else {
            context.admit_a_declared_size(Some(length)).is_ok()
        }
    }

    fn scanned(
        &mut self,
        file: &StoredFile,
        are_packed: bool,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if file.length == 0 {
            return Ok(None);
        }
        if file.data.offset < HEADER_END_FOR_THE_REFERENCE
            || !self.admits(file.data.length, context)
            || file.data.end() > self.object.length()
        {
            self.left_something_out = true;
            return Ok(None);
        }
        let output = if are_packed {
            self.unpacked(file, context)?
        } else {
            Some(context.content_owed().handed_on_as(Part {
                bytes: PartBytes::Window {
                    offset: file.data.offset,
                    length: file.data.length,
                },
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            }))
        };
        Ok(output)
    }

    fn unpacked(
        &mut self,
        file: &StoredFile,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let threefold = file.length.wrapping_mul(ROOM_FOR_A_PACKED_BYTE);
        let room =
            if file.declared_length <= threefold && self.admits(u64::from(threefold), context) {
                threefold
            } else if self.admits(u64::from(file.declared_length), context) {
                file.declared_length
            } else {
                self.left_something_out = true;
                return Ok(None);
            };
        let owed = context.content_owed();
        let mut production = context.produce()?;
        let room = u64::from(room);
        let inflated = inflate(
            &self.object,
            file.data,
            room.saturating_add(1),
            production.as_mut(),
        )?;
        let length = production.length();
        if inflated.end != StreamEnd::AtItsOwnEnd || length > room || length == 0 {
            released_unfinished(production);
            owed.was_never_of_this_format("a file read again with the whole package");
            self.left_something_out = true;
            return Ok(None);
        }
        self.left_something_out |=
            inflated.stream.length < file.data.length || length != u64::from(file.declared_length);
        Ok(Some(inflated_part(
            owed,
            production,
            inflated,
            FoundBy::TheReference,
            context,
        )))
    }

    fn read_on(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(header) = self.header else {
            self.step = Step::Read;
            return Ok(None);
        };
        if std::mem::take(&mut self.awaiting_a_file)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.left_something_out = true;
            self.step = Step::Read;
            return Ok(None);
        }
        if let Some(file) = self.files.pop_front() {
            let output = self.scanned(&file, header.files_are_packed(), context)?;
            self.awaiting_a_file = output.is_some();
            return Ok(output);
        }
        if self.records_left == 0 {
            self.step = Step::Read;
        } else if self.next_record(header.languages)? {
            self.records_left = self.records_left.saturating_sub(1);
        } else {
            self.left_something_out = true;
            self.step = Step::Read;
        }
        Ok(None)
    }

    fn read_again_as_the_format_defines(&self) -> ModuleOutput<'o> {
        let whole = everything_in(&self.object);
        ModuleOutput::Part(Part {
            bytes: PartBytes::Window {
                offset: whole.offset,
                length: whole.length,
            },
            role: PartRole::Child {
                kind: Some(ObjectKind::SymbianInstaller),
                found_by: FoundBy::DebarAlone,
            },
        })
    }
}

impl<'o> PartSource<'o> for OldPackageAsTheReferenceReads<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = match self.step {
                Step::Reading => self.read_on(context)?,
                Step::Read => {
                    self.step = Step::Finished;
                    if !context.content_the_reference_passes_over_is_scanned() {
                        return Ok(None);
                    }
                    let is_read = match self.header {
                        Some(header)
                            if !self.left_something_out && form_of(&self.object)? == Form::Old =>
                        {
                            nothing_is_left_unread(&self.object, header, context)?
                        }
                        _ => false,
                    };
                    (!is_read).then(|| self.read_again_as_the_format_defines())
                }
                Step::Finished => return Ok(None),
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}
