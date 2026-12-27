use debar_image::FoundBy;
use debar_platform::input::ObjectBytes as _;

use crate::accounts::{DecodedRun, DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::{
    contained_beyond_the_reference, hand_on_beyond_the_reference, read_beyond_the_reference,
    refused,
};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::deflate_decoder::{StoredLengths, WindowLeft};
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow, PartBytes};
use crate::nullsoft_installer::block_stream::{BlockStream, StreamEnd};
use crate::nullsoft_installer::compression::Coding;
use crate::nullsoft_installer::first_header::{FIRST_HEADER_BYTES, FirstHeader};
use crate::nullsoft_installer::kept_run::{KeptRun, RunIs};
use crate::nullsoft_installer::length_words::WORD_BYTES;
use crate::nullsoft_installer::parts::{
    FileIs, HeaderBlock, Ready, handed_on, holds_nothing, is_no_uninstaller,
};
use crate::nullsoft_installer::script::{
    AfterAnUninstaller, FileNamed, Left, LeftByTheWalk, NamedByTheScript, ReadAtNamedPlaces,
    UninstallerNamed, holds_a_script_that_extracts, taken_up_to,
};
use crate::nullsoft_installer::the_references_end::KeptOfAFile;
use crate::nullsoft_installer::uninstaller::{WholeUninstaller, WrittenBy};
use crate::object::Object;

const UNITS_FOR_A_FILE: u64 = 16;
const UNITS_TO_HAND_A_FILE_ON: u64 = 24;

pub struct OneStream<'o> {
    run: KeptRun<'o>,
    account: Option<DecodedRun>,
    window: ObjectWindow,
    coding: Coding,
    at: u64,
    number: u64,
    the_reference_reads_on: bool,
    the_header_was_handed_on: bool,
    kept_by_the_reference: KeptOfAFile,
    known_already: u64,
    every_reading_before_is_damaged: bool,
    stated_past_its_end: u64,
    a_limit_left_out_up_to: Option<u64>,
    script: Option<NamedByTheScript>,
    left: Option<LeftByTheWalk>,
    read_at_named_places: ReadAtNamedPlaces,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBy {
    TheReferenceAlone,
    Both,
    DebarAlone,
}

pub enum StreamWalk<'o> {
    GoesOn,
    Over,
    OverButForAnotherReading(Box<OneStream<'o>>),
}

impl<'o> OneStream<'o> {
    pub fn starting(
        installer: &Object<'o>,
        header: &FirstHeader,
        coding: Coding,
        read_by: ReadBy,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        let window = ObjectWindow {
            offset: FIRST_HEADER_BYTES,
            length: header.end().saturating_sub(FIRST_HEADER_BYTES),
        };
        let run = Self::run_of(installer, window, coding, read_by, context)?;
        Ok(run.map(|run| Self {
            run,
            account: (read_by != ReadBy::TheReferenceAlone).then(|| context.decoded_run(0)),
            window,
            coding,
            at: 0,
            number: 0,
            the_reference_reads_on: read_by != ReadBy::DebarAlone && window.length > WORD_BYTES,
            the_header_was_handed_on: false,
            kept_by_the_reference: KeptOfAFile::Whole,
            known_already: 0,
            every_reading_before_is_damaged: true,
            stated_past_its_end: 0,
            a_limit_left_out_up_to: None,
            script: None,
            left: None,
            read_at_named_places: ReadAtNamedPlaces::none_yet(),
        }))
    }

    fn run_of(
        installer: &Object<'o>,
        window: ObjectWindow,
        coding: Coding,
        read_by: ReadBy,
        context: &mut ModuleContext,
    ) -> Result<Option<KeptRun<'o>>, ModuleError> {
        let held_to_decode_it = context.regenerated_reading().growing_room();
        let opened = |installer: Object<'o>, is, context: &ModuleContext| {
            let window_left = WindowLeft::default();
            let stream = BlockStream::starting(&installer, window, coding, &window_left, context)?;
            let work = installer.work();
            Ok(KeptRun::of(stream, is, work, held_to_decode_it, context))
        };
        if read_by != ReadBy::DebarAlone {
            return opened(installer.clone(), RunIs::Required, context).map(Some);
        }
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let installer = read_beyond_the_reference(installer, &beyond);
        let run = opened(installer, RunIs::Extra, &beyond);
        context.name_what_was_left_out_of(beyond);
        contained_beyond_the_reference(FoundBy::DebarAlone, run, context)
    }

    pub fn starts_with(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        if self.starts_with_the_header_or_names_what_refused_it(installer, header, context)? {
            return Ok(true);
        }
        let first_complement_at = self.run.stream().first_complement_at();
        let is_doubtful = self.coding == Coding::Deflate(StoredLengths::Alone)
            && first_complement_at.is_some_and(|at| at < WORD_BYTES);
        if !is_doubtful {
            return Ok(false);
        }
        let with = Coding::Deflate(StoredLengths::WithTheirComplements);
        let again = Self::starting(installer, header, with, ReadBy::DebarAlone, context)?;
        match again {
            Some(mut again) => {
                again.starts_with_the_header_or_names_what_refused_it(installer, header, context)
            }
            None => Ok(false),
        }
    }

    fn starts_with_the_header_or_names_what_refused_it(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let starts_with_it = self.starts_with_the_header(installer, header, context)?;
        if !starts_with_it {
            self.run.name_what_refused_it(context);
        }
        Ok(starts_with_it)
    }

    fn starts_with_the_header(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let length = u64::from(header.header_length);
        let first = self.first_word(context)?.map(u64::from);
        if first.is_none_or(|first| first < length) {
            return Ok(false);
        }
        if first == Some(length) {
            return Ok(true);
        }
        let decoded = self.decoded_up_to(WORD_BYTES.saturating_add(length), context);
        self.contained(decoded, context)?;
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(false);
        };
        let block = self.run.window(WORD_BYTES, length, context);
        let block = block.map(HeaderBlock::Decoded);
        let block = block.and_then(|block| block.read_beyond_the_reference(installer, &beyond));
        let extracts = match block {
            Some(block) => holds_a_script_that_extracts(&block, [0; 3], &beyond, |_| Ok(true))
                .map_err(Into::into),
            None => Ok(false),
        };
        contained_beyond_the_reference(FoundBy::DebarAlone, extracts, context)
            .map(|extracts| extracts == Some(true))
    }

    fn first_word(&mut self, context: &mut ModuleContext) -> Result<Option<u32>, ModuleError> {
        let first = self
            .decoded_up_to(WORD_BYTES, context)
            .and_then(|()| self.run.word_at(0));
        Ok(self.contained(first, context)?.flatten())
    }

    pub fn read_by_the_reference_alone(mut self) -> Self {
        self.account = None;
        self
    }

    pub fn goes_on(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<StreamWalk<'o>, ModuleError> {
        if self.left.is_none() {
            let next = self.next_file(installer, header, header_block, context, ready);
            let next = self.contained(next, context)?;
            if next.is_none() {
                self.a_limit_left_out_up_to = Some(self.at);
            }
            if next.unwrap_or(false) {
                if let Some(script) = &mut self.script
                    && !script
                        .the_walk_handed_on(&handed_on(ready, installer)?, &installer.work())?
                {
                    context.reached_beyond_the_reference(Limit::ExtraSize);
                }
                return Ok(StreamWalk::GoesOn);
            }
            self.left = self.script.take().map(NamedByTheScript::the_walk_is_over);
        }
        let next = self.next_left(installer, context, ready);
        if self.contained(next, context)?.unwrap_or(false) {
            return Ok(StreamWalk::GoesOn);
        }
        self.closed(installer, header, context)
    }

    fn next_left(
        &mut self,
        installer: &Object<'o>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<bool, ModuleError> {
        let Some(left) = self.left.as_mut().and_then(Iterator::next) else {
            return Ok(false);
        };
        let handed_on_before = ready.len();
        match left {
            Left::File(file) => {
                self.named_file(file, installer, context, ready)?;
                let left = self.left.as_ref();
                let may_go_on = left.is_some_and(LeftByTheWalk::may_go_on_from_a_file_left);
                if ready.len() > handed_on_before && may_go_on {
                    context.reached_silently(Limit::DamagedStructure);
                }
            }
            Left::Uninstaller(named) => {
                let after = self.hands_a_whole_uninstaller_on(named, installer, context, ready)?;
                if after == AfterAnUninstaller::ItsBlocksMayBeFiles {
                    self.file_at(named.patches_at, installer, context, ready)?;
                    if let Some(patches) = self.window_at(named.patches_at, context)? {
                        self.file_at(patches.end(), installer, context, ready)?;
                    }
                }
            }
        }
        Ok(true)
    }

    fn window_at(
        &mut self,
        at: u64,
        context: &mut ModuleContext,
    ) -> Result<Option<ObjectWindow>, ModuleError> {
        self.run.work().charge_within_the_budget(UNITS_FOR_A_FILE)?;
        let starts = at.saturating_add(WORD_BYTES);
        self.decoded_up_to(starts, context)?;
        let Some(length) = self.run.word_at(at)? else {
            return Ok(None);
        };
        self.decoded_up_to(starts.saturating_add(u64::from(length)), context)?;
        let present = self.run.end().saturating_sub(starts);
        Ok(Some(ObjectWindow {
            offset: starts,
            length: u64::from(length).min(present),
        }))
    }

    fn named_file(
        &mut self,
        file: FileNamed,
        installer: &Object<'o>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        let may_be_one =
            file.is_among_the_stated || self.whole_window_at(file.at, context)?.is_some();
        if may_be_one {
            self.file_at(file.at, installer, context, ready)?;
        }
        Ok(())
    }

    fn file_at(
        &mut self,
        at: u64,
        installer: &Object<'o>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        let Some(window) = self.window_at(at, context)? else {
            return Ok(());
        };
        let file = FileIs::Installed;
        if window.end() <= self.known_already || !file.is_handed_on_at(window.length) {
            return Ok(());
        }
        let has_room =
            self.read_at_named_places
                .has_room_for(window.length, installer, self.run.end());
        if !has_room {
            context.reached_beyond_the_reference(Limit::ExtraSize);
            return Ok(());
        }
        self.run
            .work()
            .charge_within_the_budget(UNITS_TO_HAND_A_FILE_ON)?;
        let kept = self.run.window(window.offset, window.length, context);
        hand_on_beyond_the_reference(context, ready, holds_nothing, |_| {
            Ok(kept.map(|kept| {
                let bytes = PartBytes::Decoded {
                    kept,
                    from: ReadFrom::BytesOtherPartsHold,
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                };
                file.part(bytes, FoundBy::DebarAlone)
            }))
        })
    }

    fn whole_window_at(
        &mut self,
        at: u64,
        context: &mut ModuleContext,
    ) -> Result<Option<ObjectWindow>, ModuleError> {
        let window = self.window_at(at, context)?;
        let stated = self.run.word_at(at)?.map(u64::from);
        Ok(window.filter(|window| window.length > 0 && Some(window.length) == stated))
    }

    fn hands_a_whole_uninstaller_on(
        &mut self,
        named: UninstallerNamed,
        installer: &Object<'o>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<AfterAnUninstaller, ModuleError> {
        let Some(patches) = self.whole_window_at(named.patches_at, context)? else {
            return Ok(AfterAnUninstaller::NothingIsLeft);
        };
        let Some(behind) = self.whole_window_at(patches.end(), context)? else {
            return Ok(AfterAnUninstaller::NothingIsLeft);
        };
        if behind.end() <= self.known_already || !named.may_have_patches_of(patches.length) {
            return Ok(AfterAnUninstaller::NothingIsLeft);
        }
        let after = named.after_none_of(patches.length);
        let Some(program) = installer.bytes_ahead_where_it_was_found() else {
            return Ok(after);
        };
        let patch_bytes = patches.length.min(u64::from(named.patch_bytes));
        let patches = self.run.window(patches.offset, patch_bytes, context);
        let behind = self.run.window(behind.offset, behind.length, context);
        let (Some(patches), Some(behind)) = (patches, behind) else {
            return Ok(after);
        };
        let run_end = self.run.end();
        let read_at_named_places = &mut self.read_at_named_places;
        let mut is_one = false;
        hand_on_beyond_the_reference(context, ready, is_no_uninstaller, |beyond| {
            let program = read_beyond_the_reference(&program, beyond);
            let handed_on = program.length().saturating_add(behind.length());
            let written = WrittenBy {
                patches: Object::kept(patches, program.work()),
                behind_the_program: Object::kept(behind, program.work()),
                program,
            };
            let lies = WhereItLies::noted_in(beyond.accounts());
            let whole = WholeUninstaller::written_by(written, lies, beyond.regenerated_reading())?;
            is_one = whole.is_some();
            if is_one && !read_at_named_places.has_room_for(handed_on, installer, run_end) {
                return Err(refused(Limit::ExtraSize));
            }
            Ok(whole.map(|whole| {
                let bytes = PartBytes::Regenerable(Box::new(whole));
                FileIs::Installed.part(bytes, FoundBy::DebarAlone)
            }))
        })?;
        Ok(if is_one {
            AfterAnUninstaller::NothingIsLeft
        } else {
            after
        })
    }

    fn contained<T>(
        &self,
        read: Result<T, ModuleError>,
        context: &mut ModuleContext,
    ) -> Result<Option<T>, ModuleError> {
        let found_by = match self.run.is() {
            RunIs::Required => FoundBy::TheReference,
            RunIs::Extra => FoundBy::DebarAlone,
        };
        contained_beyond_the_reference(found_by, read, context)
    }

    fn decoded_up_to(
        &mut self,
        wanted: u64,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if !self.run.goes_on_before(wanted) {
            return Ok(());
        }
        if self.run.is() == RunIs::Required {
            return self.run.up_to(wanted, context);
        }
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(());
        };
        let decoded = self.run.up_to(wanted, &beyond);
        context.name_what_was_left_out_of(beyond);
        decoded
    }

    fn next_file(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<bool, ModuleError> {
        self.run.work().charge_within_the_budget(UNITS_FOR_A_FILE)?;
        if self.the_reference_reads_on {
            self.the_reference_goes_on(context)?;
        }
        if !self.the_reference_reads_on && self.account.is_none() {
            return Ok(false);
        }
        if std::mem::take(&mut self.the_header_was_handed_on)
            && let Some(header) = header_block
        {
            header.as_an_object_of_its_own(context, ready)?;
        }
        self.decoded_up_to(self.at.saturating_add(WORD_BYTES), context)?;
        let Some(length) = self.run.word_at(self.at)? else {
            return Ok(false);
        };
        let length = u64::from(length);
        let file = FileIs::numbered(self.number);
        let starts = self.at.saturating_add(WORD_BYTES);
        let ends = starts.saturating_add(length);
        if self.the_reference_reads_on && self.the_reference_ends_before(starts, context)? {
            self.the_reference_reads_on = false;
            if self.account.is_none() {
                return Ok(false);
            }
        }
        if self.is_refused(length, context) {
            self.a_limit_left_out_up_to = Some(ends);
            return Ok(false);
        }
        self.holds_no_file_in(ObjectWindow {
            offset: self.at,
            length: WORD_BYTES,
        });
        self.decoded_up_to(ends, context)?;
        let window = ObjectWindow {
            offset: starts,
            length: ends.min(self.run.end()).saturating_sub(starts),
        };
        if self.the_reference_reads_on {
            let past = self.run.stream().read_ahead().bytes_past_a_file();
            self.decoded_up_to(ends.saturating_add(past), context)?;
            let as_stated = ObjectWindow {
                offset: starts,
                length,
            };
            self.kept_by_the_reference = self.run.kept_by_the_reference(as_stated, context)?;
        }
        if window.end() <= self.known_already || !file.is_handed_on_at(window.length) {
            self.holds_no_file_in(window);
        } else {
            self.hand_on(file, window, header_block, context, ready)?;
        }
        if let Some(script) = &mut self.script {
            script.a_file_was_walked_at(self.at);
        }
        if file == FileIs::TheHeader && self.account.is_some() {
            let block = self.run.window(window.offset, window.length, context);
            let block = block.map(HeaderBlock::Decoded);
            let block = block.and_then(|block| block.read_beyond_the_reference(installer, context));
            let starts = taken_up_to(window, header.header_length);
            self.script = NamedByTheScript::read_from(None, block, starts, context)?;
        }
        self.number = self.number.saturating_add(1);
        self.at = window.end();
        self.stated_past_its_end = length.saturating_sub(window.length);
        Ok(window.length == length)
    }

    fn the_reference_goes_on(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.number > 0 && matches!(context.last_part(), Some(PartOutcome::Refused(_))) {
            self.the_reference_reads_on = false;
            return Ok(());
        }
        let past = self.run.stream().read_ahead().bytes_past_a_file();
        let starts = self.at.saturating_add(WORD_BYTES);
        self.decoded_up_to(starts.saturating_add(past), context)?;
        let read_ahead = self.run.stream().read_ahead();
        self.the_reference_reads_on = !read_ahead.leaves_no_file_from(self.at);
        Ok(())
    }

    fn the_reference_ends_before(
        &self,
        file_starts: u64,
        context: &ModuleContext,
    ) -> Result<bool, ModuleError> {
        let first_byte = ObjectWindow {
            offset: file_starts,
            length: 1,
        };
        let kept = self.run.kept_by_the_reference(first_byte, context)?;
        Ok(kept == KeptOfAFile::UpToTheEnd(0))
    }

    fn is_refused(&self, length: u64, context: &mut ModuleContext) -> bool {
        if self.the_reference_reads_on {
            let admitted = if self.account.is_some() {
                context.admit_a_part(length)
            } else {
                context.admit_what_is_not_there(length)
            };
            return admitted.is_err();
        }
        let is_too_long = context.largest_file().is_some_and(|most| length > most);
        if is_too_long {
            context.reached_silently(Limit::LargestFile);
        }
        is_too_long
    }

    fn holds_no_file_in(&self, window: ObjectWindow) {
        if let Some(account) = &self.account {
            account.is_free(window, "it holds no file, or one handed on already");
        }
    }

    fn hand_on(
        &mut self,
        file: FileIs,
        window: ObjectWindow,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        self.run
            .work()
            .charge_within_the_budget(UNITS_TO_HAND_A_FILE_ON)?;
        let Some(whole) = self.run.window(window.offset, window.length, context) else {
            return Ok(());
        };
        if file == FileIs::TheHeader {
            *header_block = Some(HeaderBlock::Decoded(std::rc::Rc::clone(&whole)));
        }
        let kept = std::mem::replace(&mut self.kept_by_the_reference, KeptOfAFile::Whole);
        let shorter = match kept {
            KeptOfAFile::UpToTheEnd(kept) if kept < window.length => Some(kept),
            KeptOfAFile::UpToTheEnd(_) | KeptOfAFile::Whole => None,
        };
        let bytes = PartBytes::Decoded {
            kept: whole,
            from: match &self.account {
                Some(run) => ReadFrom::ARun {
                    run: run.clone(),
                    window,
                },
                None => ReadFrom::BytesOtherPartsHold,
            },
            ended: DecodingEnd::WhereTheFormatEndsIt,
        };
        let by_the_reference = |bytes| file.part(bytes, FoundBy::TheReference);
        if self.the_reference_reads_on {
            let Some(length) = shorter else {
                let part = by_the_reference(bytes);
                ready.push_back(context.content_owed().handed_on_as(part));
                self.the_header_was_handed_on = file == FileIs::TheHeader;
                self.the_reference_reads_on = kept == KeptOfAFile::Whole;
                return Ok(());
            };
            self.the_reference_reads_on = false;
            let kept = self.run.window(window.offset, length, context);
            if let Some(kept) = kept.filter(|_| file.is_handed_on_at(length)) {
                let part = by_the_reference(PartBytes::Decoded {
                    kept,
                    from: ReadFrom::BytesOtherPartsHold,
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                });
                ready.push_back(context.content_owed().handed_on_as(part));
            }
        }
        hand_on_beyond_the_reference(context, ready, holds_nothing, |_| {
            Ok(Some(file.part(bytes, FoundBy::DebarAlone)))
        })
    }

    fn closed(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        context: &mut ModuleContext,
    ) -> Result<StreamWalk<'o>, ModuleError> {
        self.run.name_what_refused_it(context);
        let Some(account) = self.account.take() else {
            return Ok(StreamWalk::Over);
        };
        let left_over = self.run.end().saturating_sub(self.at);
        let ended = self.run.stream().ended();
        let is_sound_as_far_as_read = match self.a_limit_left_out_up_to {
            Some(left_out_up_to) => left_out_up_to <= self.run.end(),
            None => left_over == 0 && self.stated_past_its_end == 0,
        };
        let is_whole = is_sound_as_far_as_read && matches!(ended, Some(StreamEnd::WhereItSaysSo));
        if left_over < WORD_BYTES {
            let window = ObjectWindow {
                offset: self.at,
                length: left_over,
            };
            account.is_free(window, "it is a length cut short");
        }
        let read = self.run.stream().read();
        let unread = self.window.length.saturating_sub(read.length);
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(if unread <= LARGEST_OBJECT_LEFT_UNSCANNED {
            self.window
        } else {
            read
        });
        account.turned_out_to_hold(self.run.end());
        account.was_decoded_from(lies, DecodingEnd::WhereTheFormatEndsIt);
        let is_damaged = self.every_reading_before_is_damaged && !is_whole && ended.is_some();
        let first_complement_at = self.run.stream().first_complement_at();
        if self.coding == Coding::Deflate(StoredLengths::Alone)
            && let Some(at) = first_complement_at
        {
            let with = Coding::Deflate(StoredLengths::WithTheirComplements);
            let again = Self::starting(installer, header, with, ReadBy::DebarAlone, context)?;
            if let Some(again) = again {
                return Ok(StreamWalk::OverButForAnotherReading(Box::new(Self {
                    known_already: at,
                    every_reading_before_is_damaged: is_damaged,
                    ..again
                })));
            }
        }
        if is_damaged {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(StreamWalk::Over)
    }
}
