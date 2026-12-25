use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies, everything_in};
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::byte_store::released_unfinished;
use crate::context::{ContentBeingScanned, ModuleContext, PartOutcome};
use crate::facts::{Fact, Unsupported};
use crate::install_shield::encoded_files::{
    BeforeTheDamage, EncodedFile, MARK_BYTES, NamesLie, PACKAGE_HEADER_BYTES, PackageHeader,
    StreamEnd, Unpacked, package_header, unpack,
};
use crate::install_shield::gaps::{Gaps, scanned_by_debar_alone, what_follows};
use crate::install_shield::setups::{
    FollowedBy, SetupForm, UnmarkedFiles, a_setup_starts_at, form_marked_at,
    nothing_but_whole_setups, setup_read_by_the_format, what_a_setup_is_followed_by,
};
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

pub const PACKAGE_MARK: &[u8] = b"InstallShield\0";
pub const SETUP_STREAM_MARK: &[u8] = b"ISSetupStream\0";
pub const FIRST_FILE_AT: u64 = MARK_BYTES + PACKAGE_HEADER_BYTES;
const MARK_LOOKED_FOR_WITHIN: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAs {
    TheReferenceReads,
    TheFormatDefines,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftOfAGap {
    ASetup(ObjectWindow),
    ASetupNotReadWhole {
        before_it: ObjectWindow,
        itself: ObjectWindow,
    },
    WhatFollowsTheFiles(ObjectWindow),
    BytesOfNoSetup(ObjectWindow),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    WithAWholeStream,
    AtDamageOrAStoredFile,
}

enum Step {
    Files,
    FromItsMark { starts_at: u64 },
    WholeAgain,
    Unread(Gaps),
    Finished,
}

fn counts_as_read(window: ObjectWindow, context: &ModuleContext) {
    if let Some(accounts) = context.accounts() {
        accounts.scanned_window(window);
    }
}

pub struct Package<'o> {
    object: Object<'o>,
    read_as: ReadAs,
    names_lie: NamesLie,
    next_file_at: u64,
    files_left: u32,
    files_scanned: u64,
    awaiting_the_file: bool,
    whole_again: bool,
    went_past_its_count: bool,
    ended: Ended,
    left_of_a_gap: Option<LeftOfAGap>,
    step: Step,
}

impl<'o> Package<'o> {
    pub fn opened(object: Object<'o>, context: &mut ModuleContext) -> Result<Self, ModuleError> {
        let read_as = match context.content_being_scanned() {
            ContentBeingScanned::Required => ReadAs::TheReferenceReads,
            ContentBeingScanned::Extra => ReadAs::TheFormatDefines,
        };
        let mut package = Self::not_yet_read(object, read_as);
        package.header_read(context)?;
        Ok(package)
    }

    pub fn opened_as_a_setup_stream(
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Self, ModuleError> {
        let mut package = Self {
            names_lie: NamesLie::BehindTheirOwnLength,
            ..Self::not_yet_read(object, ReadAs::TheFormatDefines)
        };
        package.header_read(context)?;
        Ok(package)
    }

    const fn not_yet_read(object: Object<'o>, read_as: ReadAs) -> Self {
        Self {
            object,
            read_as,
            names_lie: NamesLie::InFieldsOfOneLength,
            next_file_at: FIRST_FILE_AT,
            files_left: 0,
            files_scanned: 0,
            awaiting_the_file: false,
            whole_again: false,
            went_past_its_count: false,
            ended: Ended::AtDamageOrAStoredFile,
            left_of_a_gap: None,
            step: Step::Files,
        }
    }

    fn header_read(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.read_as == ReadAs::TheFormatDefines
            && self.names_lie == NamesLie::InFieldsOfOneLength
            && let Some(starts_at) = self.where_its_mark_lies()?
            && starts_at > 0
        {
            self.step = Step::FromItsMark { starts_at };
            return Ok(());
        }
        let header = package_header(&self.object, 0, self.names_lie)?;
        match (header, self.read_as) {
            (PackageHeader::Counts(count), _) => {
                self.files_left = count;
                counts_as_read(
                    ObjectWindow {
                        offset: 0,
                        length: FIRST_FILE_AT,
                    },
                    context,
                );
            }
            (PackageHeader::WithFieldsTheReferenceRefuses { count }, ReadAs::TheFormatDefines) => {
                self.files_left = count;
            }
            (PackageHeader::WithFieldsTheReferenceRefuses { .. }, ReadAs::TheReferenceReads)
            | (PackageHeader::CutShort, _) => {
                self.left_unread_under(Limit::DamagedStructure, context);
                self.step = self.after_the_files();
            }
        }
        Ok(())
    }

    fn where_its_mark_lies(&self) -> Result<Option<u64>, InputError> {
        let length = self
            .object
            .length()
            .min(MARK_LOOKED_FOR_WITHIN.saturating_add(MARK_BYTES));
        let mut start = vec![0; usize::try_from(length).unwrap_or(0)];
        self.object.read_at(0, &mut start)?;
        Ok(start
            .windows(PACKAGE_MARK.len())
            .position(|window| window == PACKAGE_MARK)
            .and_then(|at| u64::try_from(at).ok()))
    }

    fn left_unread_under(&mut self, limit: Limit, context: &mut ModuleContext) {
        context.reached_silently(limit);
        self.whole_again = self.read_as == ReadAs::TheReferenceReads;
    }

    fn after_the_files(&self) -> Step {
        if self.whole_again {
            Step::WholeAgain
        } else {
            Step::Unread(Gaps::in_the_window(everything_in(&self.object)))
        }
    }

    fn next_file(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_the_file) && self.ended_after_the_last(context) {
            self.step = self.after_the_files();
            return Ok(None);
        }
        let Some(file) = self.file_to_read(context)? else {
            self.step = self.after_the_files();
            return Ok(None);
        };
        self.files_left = self.files_left.saturating_sub(1);
        self.next_file_at = file.data.end();
        self.ended = Ended::AtDamageOrAStoredFile;
        if self.read_as == ReadAs::TheReferenceReads
            && context
                .largest_file()
                .is_some_and(|largest| file.data.length > largest)
        {
            self.left_unread_under(Limit::LargestFile, context);
            return Ok(None);
        }
        for window in file.fields_read {
            counts_as_read(window, context);
        }
        if file.data.length == 0 {
            return Ok(None);
        }
        let owed = context.content_owed();
        if self.read_as == ReadAs::TheFormatDefines
            && file.is_stored
            && !self.holds_a_whole_stream_all_the_same(&file, context)?
        {
            return Ok(Some(
                owed.handed_on_as(Part {
                    bytes: PartBytes::Window {
                        offset: file.data.offset,
                        length: file
                            .data
                            .length
                            .min(self.object.length().saturating_sub(file.data.offset)),
                    },
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::DebarAlone,
                    },
                }),
            ));
        }
        self.unpacked(&file, owed, context)
    }

    fn holds_a_whole_stream_all_the_same(
        &self,
        file: &EncodedFile,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        if !file.may_be_scrambled_all_the_same(&self.object)? {
            return Ok(false);
        }
        let mut production = context.produce()?;
        let unpacked = unpack(
            &self.object,
            file,
            BeforeTheDamage::AllKept,
            most_written(context),
            production.as_mut(),
        )?;
        released_unfinished(production);
        Ok(matches!(
            unpacked.end,
            StreamEnd::AtItsOwnEnd | StreamEnd::PastTheMostWritten
        ))
    }

    fn ended_after_the_last(&mut self, context: &mut ModuleContext) -> bool {
        if self.read_as == ReadAs::TheFormatDefines {
            return false;
        }
        if let Some(PartOutcome::Refused(limit)) = context.last_part() {
            self.left_unread_under(limit, context);
            return true;
        }
        self.files_scanned = self.files_scanned.saturating_add(1);
        if context
            .most_files()
            .is_some_and(|most| self.files_scanned >= most)
        {
            self.left_unread_under(Limit::MostFiles, context);
            return true;
        }
        false
    }

    fn file_to_read(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<EncodedFile>, ModuleError> {
        let file = EncodedFile::next_at(&self.object, self.next_file_at, self.names_lie)?;
        let whole = file
            .as_ref()
            .is_some_and(|file| file.is_whole_in(&self.object));
        if self.files_left == 0 {
            let goes_on =
                whole && (self.went_past_its_count || !self.a_setup_or_nothing_follows(context)?);
            if !goes_on {
                return Ok(None);
            }
            self.went_past_its_count = true;
            self.left_unread_under(Limit::DamagedStructure, context);
            return Ok(file.filter(|_| self.read_as == ReadAs::TheFormatDefines));
        }
        if whole {
            return Ok(file);
        }
        let holds_nothing = file.as_ref().is_some_and(EncodedFile::holds_nothing);
        let is_a_setup = holds_nothing
            && self.read_as == ReadAs::TheFormatDefines
            && a_setup_starts_at(&self.object, self.next_file_at)?;
        if is_a_setup {
            self.left_unread_under(Limit::DamagedStructure, context);
            return Ok(None);
        }
        if self.read_as == ReadAs::TheReferenceReads {
            self.left_unread_under(Limit::DamagedStructure, context);
            return Ok(None);
        }
        if !holds_nothing {
            self.left_unread_under(Limit::DamagedStructure, context);
        }
        Ok(file)
    }

    fn a_setup_or_nothing_follows(&self, context: &mut ModuleContext) -> Result<bool, ModuleError> {
        let after_the_files = what_follows(self.next_file_at, self.object.length());
        Ok(self.what_lies_in(after_the_files, context)? != FollowedBy::SomethingElse)
    }

    fn what_lies_in(
        &self,
        after_it: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<FollowedBy, ModuleError> {
        let read_apart = read_beyond_the_reference(&self.object, context);
        let unmarked = UnmarkedFiles::CountInAnInstaller;
        let followed_by =
            what_a_setup_is_followed_by(&read_apart, after_it, unmarked).map_err(ModuleError::from);
        Ok(
            contained_beyond_the_reference(FoundBy::DebarAlone, followed_by, context)?
                .unwrap_or(FollowedBy::SomethingElse),
        )
    }

    fn holds_nothing_but_whole_setups(
        &self,
        setups: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let read_apart = read_beyond_the_reference(&self.object, context);
        let whole = form_marked_at(&read_apart, setups.offset)
            .and_then(|form| {
                let form = form.unwrap_or(SetupForm::Records);
                nothing_but_whole_setups(&read_apart, setups, form)
            })
            .map_err(ModuleError::from);
        Ok(contained_beyond_the_reference(FoundBy::DebarAlone, whole, context)?.unwrap_or(true))
    }

    fn unpacked(
        &mut self,
        file: &EncodedFile,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let data = file.data;
        let before_the_damage = match self.read_as {
            ReadAs::TheReferenceReads => BeforeTheDamage::KeptAsTheReferenceKeepsIt,
            ReadAs::TheFormatDefines => BeforeTheDamage::AllKept,
        };
        let mut production = context.produce()?;
        let unpacked = unpack(
            &self.object,
            file,
            before_the_damage,
            most_written(context),
            production.as_mut(),
        )?;
        if unpacked.end == StreamEnd::PastTheMostWritten
            && let Err(limit) = context.admit_a_part(production.length())
        {
            released_unfinished(production);
            context.left_out_under(limit).settles(owed);
            if self.read_as == ReadAs::TheReferenceReads {
                self.left_unread_under(limit, context);
                self.step = self.after_the_files();
            }
            return Ok(None);
        }
        let is_whole = self.damage_noted(data, unpacked, context);
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(ObjectWindow {
            offset: data.offset,
            length: unpacked.data_in_the_stream,
        });
        self.awaiting_the_file = true;
        Ok(Some(owed.handed_on_as(Part {
            bytes: PartBytes::Decoded {
                kept: production.finished(),
                from: ReadFrom::TheObject(Box::new(lies)),
                ended: if is_whole {
                    DecodingEnd::WhereTheFormatEndsIt
                } else {
                    DecodingEnd::BeforeIt
                },
            },
            role: PartRole::Child {
                kind: None,
                found_by: self.found_by(),
            },
        })))
    }

    fn damage_noted(
        &mut self,
        data: ObjectWindow,
        unpacked: Unpacked,
        context: &mut ModuleContext,
    ) -> bool {
        let ended = matches!(
            unpacked.end,
            StreamEnd::AtItsOwnEnd | StreamEnd::PastTheMostWritten
        );
        if !ended || unpacked.data_in_the_stream < data.length {
            self.left_unread_under(Limit::DamagedStructure, context);
        } else if unpacked.end == StreamEnd::AtItsOwnEnd && self.files_left == 0 {
            self.ended = Ended::WithAWholeStream;
        }
        if unpacked.end == StreamEnd::AtTheDamage && self.read_as == ReadAs::TheReferenceReads {
            self.next_file_at = data.offset.saturating_add(unpacked.data_read);
        }
        ended
    }

    const fn found_by(&self) -> FoundBy {
        match self.read_as {
            ReadAs::TheReferenceReads => FoundBy::TheReference,
            ReadAs::TheFormatDefines => FoundBy::DebarAlone,
        }
    }

    fn read_by_the_format_from(&self, offset: u64) -> ModuleOutput<'o> {
        setup_read_by_the_format(what_follows(offset, self.object.length()))
    }

    fn unread_handed_on(
        &mut self,
        gap: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<ModuleOutput<'o>, ModuleError> {
        if gap.offset < self.next_file_at {
            let in_the_headers = what_follows(gap.offset, gap.end().min(self.next_file_at));
            let after_the_files = what_follows(self.next_file_at, gap.end());
            if after_the_files.length > 0 {
                self.left_of_a_gap = Some(LeftOfAGap::WhatFollowsTheFiles(after_the_files));
            }
            return Ok(scanned_by_debar_alone(in_the_headers));
        }
        match self.what_lies_in(gap, context)? {
            FollowedBy::ASetup { before_it, itself } if gap.offset > 0 => {
                let is_whole = self.holds_nothing_but_whole_setups(itself, context)?;
                self.left_of_a_gap = Some(match (is_whole, before_it.length) {
                    (true, 0) => return Ok(setup_read_by_the_format(itself)),
                    (true, _) => LeftOfAGap::ASetup(itself),
                    (false, _) => LeftOfAGap::ASetupNotReadWhole { before_it, itself },
                });
                return Ok(if is_whole {
                    scanned_by_debar_alone(before_it)
                } else {
                    named_as_not_read_whole(context)
                });
            }
            FollowedBy::NothingButPaddingAndCertificates => {}
            FollowedBy::SomethingElse
                if self.ended == Ended::WithAWholeStream && !self.went_past_its_count =>
            {
                self.left_of_a_gap = Some(LeftOfAGap::BytesOfNoSetup(gap));
                return Ok(named_as_not_read_whole(context));
            }
            FollowedBy::ASetup { .. } | FollowedBy::SomethingElse => {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
        Ok(scanned_by_debar_alone(gap))
    }
}

fn named_as_not_read_whole<'o>(context: &ModuleContext) -> ModuleOutput<'o> {
    let installer = Fact::Unsupported(Unsupported::InstallShieldInstaller);
    context.content_owed().named_by(installer)
}

fn most_written(context: &ModuleContext) -> u64 {
    context
        .room_to_decode()
        .map_or(u64::MAX, |room| room.saturating_add(1))
}

impl<'o> PartSource<'o> for Package<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match self.left_of_a_gap.take() {
                Some(LeftOfAGap::ASetupNotReadWhole { before_it, itself }) => {
                    if before_it.length == 0 {
                        return Ok(Some(setup_read_by_the_format(itself)));
                    }
                    self.left_of_a_gap = Some(LeftOfAGap::ASetup(itself));
                    return Ok(Some(scanned_by_debar_alone(before_it)));
                }
                Some(LeftOfAGap::ASetup(setup)) => {
                    return Ok(Some(setup_read_by_the_format(setup)));
                }
                Some(LeftOfAGap::WhatFollowsTheFiles(gap)) => {
                    return self.unread_handed_on(gap, context).map(Some);
                }
                Some(LeftOfAGap::BytesOfNoSetup(gap)) => {
                    return Ok(Some(scanned_by_debar_alone(gap)));
                }
                None => {}
            }
            let output = match &mut self.step {
                Step::Files => self.next_file(context)?,
                Step::FromItsMark { starts_at } => {
                    let starts_at = *starts_at;
                    self.step = self.after_the_files();
                    Some(self.read_by_the_format_from(starts_at))
                }
                Step::WholeAgain => {
                    self.step = Step::Finished;
                    context
                        .content_the_reference_passes_over_is_scanned()
                        .then(|| self.read_by_the_format_from(0))
                }
                Step::Unread(gaps) => match gaps.next(context)? {
                    Some(gap) => Some(self.unread_handed_on(gap, context)?),
                    None => return Ok(None),
                },
                Step::Finished => return Ok(None),
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}
