use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::{
    hand_on_beyond_the_reference, read_beyond_the_reference, refused,
};
use crate::byte_store::StoreError;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::deflate_decoder::{StoredLengths, WindowLeft};
use crate::held_bytes::ChargedRoom;
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow, PartBytes};
use crate::nullsoft_installer::compression::{COMPRESSED, Coding, FIRST_BYTES_LOOKED_AT};
use crate::nullsoft_installer::first_header::{
    FIRST_HEADER_BYTES, FirstHeader, starts_with_a_first_header,
};
use crate::nullsoft_installer::in_place::inflated_in_place;
use crate::nullsoft_installer::length_words::{LengthWords, WORD_BYTES};
use crate::nullsoft_installer::one_block::{BlockEnd, OneBlock, WhenItDoesNotFit, decode};
use crate::nullsoft_installer::parts::{
    FileIs, HeaderBlock, Ready, as_it_lies, handed_on, holds_nothing, is_no_uninstaller, read_from,
    reads_as_nothing_here,
};
use crate::nullsoft_installer::script::{
    AfterAnUninstaller, FileNamed, Left, LeftByTheWalk, NamedByTheScript, ReadAtNamedPlaces,
    UninstallerNamed, holds_a_script_that_extracts, read_on_from, taken_up_to,
};
use crate::nullsoft_installer::uninstaller::{WholeUninstaller, WrittenBy, is_a_list_of_patches};
use crate::object::Object;

const UNITS_FOR_A_BLOCK: u64 = 12;
const UNITS_FOR_WHAT_A_BLOCK_HOLDS: u64 = 12;
const CHECKSUM_LENGTH: u32 = 4;
const LEAST_ROOM_THAT_ENDS_THE_REFERENCES_WALK: u64 = 8 * 1024;

pub struct BlockByBlock {
    at: u64,
    number: u64,
    words: LengthWords,
    header: FirstHeader,
    the_references: Option<TheReferencesWalk>,
    own: Option<OwnWalk>,
    left_of_the_block: Option<LeftOfABlock>,
    script: Option<NamedByTheScript>,
    left: Option<LeftByTheWalk>,
    read_at_named_places: ReadAtNamedPlaces,
}

struct TheReferencesWalk {
    coding: Coding,
    left: u32,
    window: WindowLeft,
    held_by_the_window: Option<ChargedRoom>,
}

impl TheReferencesWalk {
    fn goes_on_behind(&mut self, window: Option<WindowLeft>, context: &mut ModuleContext) {
        let Some(window) = window else {
            return;
        };
        self.held_by_the_window = context.regenerated_reading().room_for(window.bytes_held());
        if self.held_by_the_window.is_some() {
            self.window = window;
        } else {
            context.reached_silently(Limit::RegeneratedReadingMemory);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OwnWalk {
    coding: Option<Coding>,
    is_over: bool,
}

#[derive(Debug, Clone, Copy)]
struct Block {
    window: ObjectWindow,
    is_packed: bool,
    is_cut_short: bool,
    is_certain: bool,
    file: FileIs,
}

struct LeftOfABlock {
    block: Block,
    is_written: bool,
    before: Option<Reading>,
    longer: Option<LongerReading>,
}

struct LongerReading {
    kept: Rc<dyn ObjectBytes>,
    from: ReadFrom,
}

struct ReadByTheReference {
    reading: Reading,
    longer: Option<LongerReading>,
}

#[derive(Debug, Clone, Copy)]
struct Reading {
    coding: Coding,
    first_complement_at: Option<u64>,
    is_damaged: bool,
    packed_bytes_used: u64,
}

struct WholeBlock<'o> {
    bytes: Object<'o>,
    length: u64,
    read: ObjectWindow,
    read_on_from: [u64; 3],
}

impl BlockByBlock {
    pub fn as_both_read(coding: Coding, header: FirstHeader) -> Self {
        Self {
            own: Some(OwnWalk {
                coding: None,
                is_over: false,
            }),
            ..Self::as_the_reference_reads(coding, header)
        }
    }

    pub fn as_the_reference_reads(coding: Coding, header: FirstHeader) -> Self {
        Self {
            at: FIRST_HEADER_BYTES,
            number: 0,
            words: LengthWords::none_read(),
            header,
            the_references: Some(TheReferencesWalk {
                coding,
                left: header.length_the_reference_counts_down(),
                window: WindowLeft::default(),
                held_by_the_window: None,
            }),
            own: None,
            left_of_the_block: None,
            script: None,
            left: None,
            read_at_named_places: ReadAtNamedPlaces::none_yet(),
        }
    }

    pub fn as_written(header: FirstHeader) -> Self {
        Self {
            the_references: None,
            ..Self::as_both_read(Coding::Bzip2, header)
        }
    }

    pub const fn is_as_written(&self) -> bool {
        self.own.is_some()
    }

    pub fn goes_on<'o>(
        &mut self,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<bool, ModuleError> {
        if self.left.is_none() {
            if self.walks_on(installer, header_block, context, ready)? {
                if let Some(script) = &mut self.script
                    && !script
                        .the_walk_handed_on(&handed_on(ready, installer)?, &installer.work())?
                {
                    context.reached_beyond_the_reference(Limit::ExtraSize);
                }
                return Ok(true);
            }
            self.left = self.script.take().map(NamedByTheScript::the_walk_is_over);
        }
        let Some(left) = self.left.as_mut().and_then(Iterator::next) else {
            return Ok(false);
        };
        let handed_on_before = ready.len();
        match left {
            Left::File(file) => {
                self.named_file(file, installer, header_block, context, ready)?;
                if ready.len() > handed_on_before && self.may_go_on_from_a_file_left() {
                    context.reached_silently(Limit::DamagedStructure);
                }
            }
            Left::Uninstaller(named) => {
                let after = self.hands_a_whole_uninstaller_on(named, installer, context, ready)?;
                if after == AfterAnUninstaller::ItsBlocksMayBeFiles {
                    let at = named.patches_at;
                    self.file_at(at, installer, header_block, context, ready)?;
                    if let Some(patches) = self.block_at(at, installer)? {
                        let behind = patches.window.end();
                        self.file_at(behind, installer, header_block, context, ready)?;
                    }
                }
            }
        }
        Ok(true)
    }

    fn may_go_on_from_a_file_left(&self) -> bool {
        let left = self.left.as_ref();
        left.is_some_and(LeftByTheWalk::may_go_on_from_a_file_left)
    }

    fn block_at(&mut self, at: u64, installer: &Object<'_>) -> Result<Option<Block>, InputError> {
        installer
            .work()
            .charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let read = |at, into: &mut [u8]| installer.read_at(at, into);
        let Some(word) = self.words.at(at, installer.length(), read)? else {
            return Ok(None);
        };
        let offset = at.saturating_add(WORD_BYTES);
        let present = installer.length().saturating_sub(offset);
        let stated = u64::from(word & !COMPRESSED);
        let length = stated.min(present);
        Ok((length > 0).then_some(Block {
            window: ObjectWindow { offset, length },
            is_packed: word & COMPRESSED != 0,
            is_cut_short: length < stated,
            is_certain: true,
            file: FileIs::Installed,
        }))
    }

    fn named_file<'o>(
        &mut self,
        file: FileNamed,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        let Some(block) = self.block_at(file.at, installer)? else {
            return Ok(());
        };
        if file.is_among_the_stated || block.is_packed || !block.is_cut_short {
            let block = Block {
                is_certain: file.is_among_the_stated,
                ..block
            };
            self.block_left(block, installer, header_block, context, ready)?;
        }
        Ok(())
    }

    fn file_at<'o>(
        &mut self,
        at: u64,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        match self.block_at(at, installer)? {
            Some(block) => self.block_left(block, installer, header_block, context, ready),
            None => Ok(()),
        }
    }

    fn block_left<'o>(
        &mut self,
        block: Block,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        installer
            .work()
            .charge_within_the_budget(UNITS_FOR_WHAT_A_BLOCK_HOLDS)?;
        let length = block.window.length;
        if !self.read_at_named_places.has_room_for(length, installer, 0) {
            context.reached_beyond_the_reference(Limit::ExtraSize);
            return Ok(());
        }
        self.read_as_written(block, None, installer, header_block, context, ready)
    }

    fn hands_a_whole_uninstaller_on<'o>(
        &mut self,
        named: UninstallerNamed,
        installer: &Object<'o>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<AfterAnUninstaller, ModuleError> {
        let Some(program) = installer.bytes_ahead_where_it_was_found() else {
            return Ok(named.after_none_of(u64::from(named.patch_bytes)));
        };
        let mut after = AfterAnUninstaller::NothingIsLeft;
        hand_on_beyond_the_reference(context, ready, is_no_uninstaller, |beyond| {
            let installer = read_beyond_the_reference(installer, beyond);
            let program = read_beyond_the_reference(&program, beyond);
            let at = named.patches_at;
            let most = Some(named.patch_bytes);
            let is_a_list = |bytes: &Object<'o>, beyond: &ModuleContext| {
                let memory = beyond.regenerated_reading();
                is_a_list_of_patches(bytes, program.length(), memory)
            };
            let Some(patches) = self.whole_block_at(at, most, &installer, is_a_list, beyond)?
            else {
                return Ok(None);
            };
            let is_an_installer = |bytes: &Object<'o>, _: &ModuleContext| {
                starts_with_a_first_header(bytes).map_err(Into::into)
            };
            if !named.may_have_patches_of(patches.length) {
                return Ok(None);
            }
            after = named.after_none_of(patches.length);
            let mut behind_the_program = None;
            for at in patches.read_on_from {
                let block = self.whole_block_at(at, None, &installer, is_an_installer, beyond)?;
                let Some(block) = block else {
                    continue;
                };
                if starts_with_a_first_header(&block.bytes)? {
                    behind_the_program = Some(block);
                    break;
                }
                behind_the_program.get_or_insert(block);
            }
            let Some(behind_the_program) = behind_the_program else {
                return Ok(None);
            };
            let handed_on = program.length();
            let mut lies = WhereItLies::noted_in(beyond.accounts());
            lies.read_on_from(patches.read);
            lies.read_on_from(behind_the_program.read);
            let written = WrittenBy {
                program,
                patches: patches.bytes,
                behind_the_program: behind_the_program.bytes,
            };
            let whole = WholeUninstaller::written_by(written, lies, beyond.regenerated_reading())?;
            if whole.is_some() {
                after = AfterAnUninstaller::NothingIsLeft;
                let read_at_named_places = &mut self.read_at_named_places;
                if !read_at_named_places.has_room_for(handed_on, &installer, 0) {
                    return Err(refused(Limit::ExtraSize));
                }
            }
            Ok(whole.map(|whole| {
                let bytes = PartBytes::Regenerable(Box::new(whole));
                FileIs::Installed.part(bytes, FoundBy::DebarAlone)
            }))
        })?;
        Ok(after)
    }

    fn whole_block_at<'o>(
        &mut self,
        at: u64,
        most: Option<u32>,
        installer: &Object<'o>,
        is_as_wanted: impl Fn(&Object<'o>, &ModuleContext) -> Result<bool, ModuleError>,
        context: &ModuleContext,
    ) -> Result<Option<WholeBlock<'o>>, ModuleError> {
        installer
            .work()
            .charge_within_the_budget(UNITS_FOR_WHAT_A_BLOCK_HOLDS)?;
        let Some(block) = self
            .block_at(at, installer)?
            .filter(|block| !block.is_cut_short)
        else {
            return Ok(None);
        };
        let length = block.window.length;
        if !self.read_at_named_places.has_room_for(length, installer, 0) {
            return Err(refused(Limit::ExtraSize));
        }
        let up_to_most = |bytes: &Object<'o>| {
            let most = most.map_or(u64::MAX, u64::from);
            bytes.window(0, bytes.length().min(most))
        };
        let own = self.own_coding(block, installer)?;
        let Some(coding) = own.filter(|_| block.is_packed) else {
            let bytes = installer.window(block.window.offset, block.window.length);
            return Ok(bytes
                .and_then(|bytes| up_to_most(&bytes))
                .map(|bytes| WholeBlock {
                    bytes,
                    length,
                    read: block.window,
                    read_on_from: taken_up_to(block.window, most.unwrap_or(u32::MAX)),
                }));
        };
        let decoded = |coding, context: &ModuleContext| {
            let when = WhenItDoesNotFit::IsRefused;
            let window_left = WindowLeft::default();
            let made = decode(installer, block.window, coding, &window_left, when, context)?;
            match made.ended {
                BlockEnd::Refused(limit) => return Err(refused(limit)),
                BlockEnd::PastTheMostWritten => return Err(refused(Limit::LargestFile)),
                BlockEnd::OfTheStream(_) => {}
            }
            let bytes = made.kept.and_then(|kept| {
                let bytes = Object::kept(kept, installer.work());
                up_to_most(&bytes)
            });
            let whole = bytes.map(|bytes| WholeBlock {
                bytes,
                length: made.length,
                read: all_but_a_few_bytes(block.window, made.read),
                read_on_from: read_on_from(block.window, made.read.length),
            });
            Ok((whole, made.first_complement_at))
        };
        let (made, first_complement_at) = decoded(coding, context)?;
        let is_doubtful = match &made {
            Some(made) => first_complement_at.is_some() && !is_as_wanted(&made.bytes, context)?,
            None => false,
        };
        if is_doubtful {
            let with = Coding::Deflate(StoredLengths::WithTheirComplements);
            let (again, _) = decoded(with, context)?;
            if let Some(again) = again
                && is_as_wanted(&again.bytes, context)?
            {
                return Ok(Some(again));
            }
        }
        Ok(made)
    }

    fn walks_on<'o>(
        &mut self,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<bool, ModuleError> {
        if let Some(left) = self.left_of_the_block.take() {
            let LeftOfABlock { block, before, .. } = left;
            if before.is_some() && matches!(context.last_part(), Some(PartOutcome::Refused(_))) {
                self.the_references = None;
            }
            if let Some(LongerReading { kept, from }) = left.longer {
                hand_on_beyond_the_reference(context, ready, holds_nothing, |_| {
                    let bytes = decoded(kept, from);
                    Ok(Some(block.file.part(bytes, FoundBy::DebarAlone)))
                })?;
            }
            if left.is_written {
                self.read_as_written(block, before, installer, header_block, context, ready)?;
            }
            return Ok(true);
        }
        installer
            .work()
            .charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let read = |at, into: &mut [u8]| installer.read_at(at, into);
        let Some(word) = self.words.at(self.at, self.header.present, read)? else {
            if self.own.is_some_and(|own| !own.is_over) && self.at < self.header.blocks().end() {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(false);
        };
        let starts_at = self.at;
        let length = word & !COMPRESSED;
        let window = ObjectWindow {
            offset: self.at.saturating_add(WORD_BYTES),
            length: u64::from(length),
        };
        let is_the_references = self.the_reference_reads(length, window);
        let is_written = self.is_written_here(word, window, context);
        if is_written.is_none() && self.is_over() {
            return Ok(false);
        }
        if is_written.is_some()
            && let Some(script) = &mut self.script
        {
            script.a_file_was_walked_at(starts_at);
        }
        let block = Block {
            window: is_written.unwrap_or(window),
            is_packed: word & COMPRESSED != 0,
            is_cut_short: is_written.is_some_and(|written| written.length < window.length),
            is_certain: true,
            file: FileIs::numbered(self.number),
        };
        self.number = self.number.saturating_add(1);
        self.at = window.end();
        if block.window.length == 0 {
            return Ok(true);
        }
        installer
            .work()
            .charge_within_the_budget(UNITS_FOR_WHAT_A_BLOCK_HOLDS)?;
        let before = if is_the_references {
            self.read_as_the_reference_does(block, installer, header_block, context, ready)?
        } else {
            None
        };
        let (before, mut longer) = match before {
            Some(ReadByTheReference { reading, longer }) => (Some(reading), longer),
            None => (None, None),
        };
        let is_written = is_written.is_some();
        if block.file == FileIs::TheHeader && is_written {
            let own = self.own_coding(block, installer)?;
            let is_handed_on_later = own
                .zip(before)
                .is_some_and(|(own, before)| own.is_the_same_form_as(before.coding));
            longer = longer.filter(|_| !is_handed_on_later);
        }
        if is_written || longer.is_some() {
            self.left_of_the_block = Some(LeftOfABlock {
                block,
                is_written,
                before,
                longer,
            });
        }
        Ok(true)
    }

    fn is_over(&self) -> bool {
        self.the_references.is_none() && self.own.is_none_or(|own| own.is_over)
    }

    fn the_reference_reads(&mut self, length: u32, window: ObjectWindow) -> bool {
        let Some(walk) = &mut self.the_references else {
            return false;
        };
        if walk.left != CHECKSUM_LENGTH && length == 0 {
            return true;
        }
        let left = walk
            .left
            .checked_sub(CHECKSUM_LENGTH)
            .filter(|left| *left > 0)
            .and_then(|left| left.checked_sub(length));
        match left {
            Some(left) if window.end() <= self.header.present => {
                walk.left = left;
                true
            }
            _ => {
                self.the_references = None;
                false
            }
        }
    }

    fn is_written_here(
        &mut self,
        word: u32,
        window: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Option<ObjectWindow> {
        let own = self.own.as_mut().filter(|own| !own.is_over)?;
        if self.at >= self.header.blocks().end() {
            own.is_over = true;
            return None;
        }
        let present = self.header.end().checked_sub(window.offset);
        if let (Some(_), Some(accounts)) = (present, context.accounts()) {
            accounts.read_as_structure(ObjectWindow {
                offset: self.at,
                length: WORD_BYTES,
            });
        }
        let is_a_checksum = present == Some(0) && word != 0;
        if is_a_checksum {
            own.is_over = true;
            return None;
        }
        let length = window.length.min(present.unwrap_or(0));
        if present.is_none() || length < window.length {
            own.is_over = true;
            context.reached_silently(Limit::DamagedStructure);
        }
        present.map(|_| ObjectWindow { length, ..window })
    }

    fn read_as_the_reference_does<'o>(
        &mut self,
        block: Block,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<Option<ReadByTheReference>, ModuleError> {
        let admitted = if self.own.is_some() {
            context.admit_a_part(block.window.length)
        } else {
            context.admit_what_is_not_there(block.window.length)
        };
        match admitted {
            Ok(()) => {}
            Err(Limit::LargestFile | Limit::LargestScan) => return Ok(None),
            Err(_) => {
                self.the_references = None;
                return Ok(None);
            }
        }
        let own = self.own_coding(block, installer)?;
        let Some(walk) = &mut self.the_references else {
            return Ok(None);
        };
        let coding = walk.coding;
        if !block.is_packed {
            if block.file.is_handed_on_at(block.window.length) {
                let bytes = as_it_lies(block.window);
                let part = block.file.part(bytes, FoundBy::TheReference);
                ready.push_back(context.content_owed().handed_on_as(part));
                block.is_the_header_as_it_lies(header_block);
            } else {
                holds_too_little(block.window, context);
            }
            return Ok(Some(Reading::sound(coding).alone()));
        }
        let owed = context.content_owed();
        let window_left = std::mem::take(&mut walk.window);
        walk.held_by_the_window = None;
        let made = match decode(
            installer,
            block.window,
            coding,
            &window_left,
            WhenItDoesNotFit::IsRefused,
            context,
        ) {
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.left_out_under(limit).settles(owed);
                return Ok(None);
            }
            made => made?,
        };
        let reading = Reading::of(coding, &made);
        match made.ended {
            BlockEnd::Refused(limit) => {
                context.left_out_under(limit).settles(owed);
                walk.goes_on_behind(made.window_left(), context);
                return Ok(None);
            }
            BlockEnd::PastTheMostWritten => {
                let room = context.room_to_decode().unwrap_or(u64::MAX);
                let limit = context
                    .admit(made.length)
                    .err()
                    .unwrap_or(Limit::LargestFile);
                context.left_out_under(limit).settles(owed);
                if room >= LEAST_ROOM_THAT_ENDS_THE_REFERENCES_WALK {
                    self.the_references = None;
                } else {
                    walk.goes_on_behind(made.window_left(), context);
                }
                let reading = Reading::sound(coding).alone();
                return Ok((limit == Limit::LargestFile).then_some(reading));
            }
            BlockEnd::OfTheStream(_) => {}
        }
        let is_as_written = own.is_some_and(|own| own.is_the_same_form_as(coding));
        if let Some(whole) = &made.kept
            && block.file.is_handed_on_at(made.length)
        {
            block.is_the_header(header_block, whole);
        }
        let longer =
            block.hand_on_as_the_reference_does(&made, is_as_written, owed, context, ready)?;
        if let Some(walk) = &mut self.the_references {
            walk.goes_on_behind(made.window_left(), context);
        }
        Ok(Some(ReadByTheReference { reading, longer }))
    }

    fn own_coding(
        &mut self,
        block: Block,
        installer: &Object<'_>,
    ) -> Result<Option<Coding>, ModuleError> {
        let Some(own) = &mut self.own else {
            return Ok(None);
        };
        if own.coding.is_none() && block.is_packed {
            own.coding = Some(coding_at(installer, block.window)?);
        }
        Ok(own.coding)
    }

    fn read_as_written<'o>(
        &mut self,
        block: Block,
        before: Option<Reading>,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        let own = self.own_coding(block, installer)?;
        if block.file == FileIs::TheHeader && before.is_none() {
            *header_block = None;
        }
        let read_before = match own {
            Some(own) if block.is_packed => {
                let before = before.filter(|before| own.is_the_same_form_as(before.coding));
                let is_read_before = before.is_some();
                let mut beyond = Beyond {
                    installer,
                    header_block: &mut *header_block,
                    context: &mut *context,
                    ready: &mut *ready,
                };
                let reading = match before {
                    Some(reading) => reading,
                    None => beyond.decoded(block, own, 0)?,
                };
                beyond.reads_the_script(block, reading, &mut self.script)?;
                let is_damaged = match reading.first_complement_at {
                    Some(at) => {
                        let with = Coding::Deflate(StoredLengths::WithTheirComplements);
                        let again = beyond.decoded(block, with, at)?;
                        beyond.reads_the_script(block, again, &mut self.script)?;
                        reading.is_damaged && again.is_damaged
                    }
                    None => reading.is_damaged,
                };
                if is_damaged && block.is_certain {
                    context.reached_silently(Limit::DamagedStructure);
                }
                is_read_before
            }
            _ => {
                if before.is_none() {
                    if block.file.is_handed_on_at(block.window.length) {
                        block.is_the_header_as_it_lies(header_block);
                        hand_on_beyond_the_reference(context, ready, holds_nothing, |_| {
                            let bytes = as_it_lies(block.window);
                            Ok(Some(block.file.part(bytes, FoundBy::DebarAlone)))
                        })?;
                    } else {
                        holds_too_little(block.window, context);
                    }
                }
                if block.file == FileIs::TheHeader {
                    let header = header_block.as_ref();
                    let header = header
                        .and_then(|header| header.read_beyond_the_reference(installer, context));
                    let starts = taken_up_to(block.window, self.header.header_length);
                    self.script = NamedByTheScript::read_from(None, header, starts, context)?;
                }
                before.is_some()
            }
        };
        if block.file == FileIs::TheHeader
            && read_before
            && let Some(header) = header_block
        {
            header.as_an_object_of_its_own(context, ready)?;
        }
        Ok(())
    }
}

struct Beyond<'a, 'o, 'c, 's> {
    installer: &'a Object<'o>,
    header_block: &'a mut Option<HeaderBlock>,
    context: &'c mut ModuleContext<'s>,
    ready: &'a mut Ready<'o>,
}

impl Beyond<'_, '_, '_, '_> {
    fn reads_the_script(
        &mut self,
        header: Block,
        reading: Reading,
        script: &mut Option<NamedByTheScript>,
    ) -> Result<(), ModuleError> {
        if header.file != FileIs::TheHeader {
            return Ok(());
        }
        let block = self.header_block.as_ref();
        let block =
            block.and_then(|block| block.read_beyond_the_reference(self.installer, self.context));
        let starts = read_on_from(header.window, reading.packed_bytes_used);
        *script = NamedByTheScript::read_from(script.take(), block, starts, self.context)?;
        Ok(())
    }

    fn decoded(
        &mut self,
        block: Block,
        coding: Coding,
        known_already: u64,
    ) -> Result<Reading, ModuleError> {
        let mut reading = Reading::sound(coding);
        let charged_by_its_reader = self.installer;
        let header_block = &mut *self.header_block;
        hand_on_beyond_the_reference(self.context, self.ready, holds_nothing, |beyond| {
            let installer = read_beyond_the_reference(charged_by_its_reader, beyond);
            let window_left = WindowLeft::default();
            let made = decode(
                &installer,
                block.window,
                coding,
                &window_left,
                WhenItDoesNotFit::IsMeasured,
                beyond,
            )?;
            match made.ended {
                BlockEnd::Refused(limit) => return Err(refused(limit)),
                BlockEnd::PastTheMostWritten => return Err(refused(Limit::LargestFile)),
                BlockEnd::OfTheStream(_) => {}
            }
            reading = Reading::of(coding, &made);
            if block.is_cut_short && !block.is_certain && made.ended.is_damage() {
                return Ok(None);
            }
            if made.length <= known_already || !block.file.is_handed_on_at(made.length) {
                return Ok(None);
            }
            let read = all_but_a_few_bytes(block.window, made.read);
            let bytes = match (made.kept, coding) {
                (Some(kept), _) => {
                    block.is_the_header(header_block, &kept);
                    decoded(kept, read_from(read, beyond))
                }
                (None, Coding::Deflate(stored_lengths)) => {
                    if block.file == FileIs::TheHeader {
                        beyond.reached_silently(Limit::ExtraSize);
                    }
                    let mut lies = WhereItLies::noted_in(beyond.accounts());
                    lies.read_on_from(read);
                    PartBytes::Regenerable(Box::new(inflated_in_place(
                        charged_by_its_reader,
                        block.window,
                        stored_lengths,
                        made.length,
                        beyond.regenerated_reading(),
                        lies,
                    )))
                }
                (None, _) => return Ok(None),
            };
            Ok(Some(block.file.part(bytes, FoundBy::DebarAlone)))
        })?;
        Ok(reading)
    }
}

impl Block {
    fn hand_on_as_the_reference_does(
        self,
        made: &OneBlock<'_>,
        is_as_written: bool,
        owed: ContentOwed,
        context: &ModuleContext,
        ready: &mut Ready<'_>,
    ) -> Result<Option<LongerReading>, ModuleError> {
        let from = if is_as_written {
            read_from(all_but_a_few_bytes(self.window, made.read), context)
        } else {
            ReadFrom::BytesOtherPartsHold
        };
        let is_handed_on = |length| self.file.is_handed_on_at(length);
        let Some(whole) = made.kept.as_ref().filter(|_| is_handed_on(made.length)) else {
            if is_as_written {
                holds_too_little(self.window, context);
                holds_nothing(owed);
            } else {
                reads_as_nothing_here(owed);
            }
            return Ok(None);
        };
        let hand_on = |owed: ContentOwed, kept, from, ready: &mut Ready<'_>| {
            let part = self.file.part(decoded(kept, from), FoundBy::TheReference);
            ready.push_back(owed.handed_on_as(part));
        };
        let length = made.length_kept_by_the_reference(context)?;
        if length == made.length {
            hand_on(owed, Rc::clone(whole), from, ready);
            return Ok(None);
        }
        match KeptWindow::of(whole, 0, length).filter(|_| is_handed_on(length)) {
            Some(kept) => hand_on(owed, Rc::new(kept), ReadFrom::BytesOtherPartsHold, ready),
            None => reads_as_nothing_here(owed),
        }
        Ok(Some(LongerReading {
            kept: Rc::clone(whole),
            from,
        }))
    }

    fn is_the_header(self, header_block: &mut Option<HeaderBlock>, kept: &Rc<dyn ObjectBytes>) {
        if self.file == FileIs::TheHeader {
            *header_block = Some(HeaderBlock::Decoded(Rc::clone(kept)));
        }
    }

    fn is_the_header_as_it_lies(self, header_block: &mut Option<HeaderBlock>) {
        if self.file == FileIs::TheHeader {
            *header_block = Some(HeaderBlock::AsItLies(self.window));
        }
    }
}

impl Reading {
    const fn sound(coding: Coding) -> Self {
        Self {
            coding,
            first_complement_at: None,
            is_damaged: false,
            packed_bytes_used: u64::MAX,
        }
    }

    const fn alone(self) -> ReadByTheReference {
        ReadByTheReference {
            reading: self,
            longer: None,
        }
    }

    fn of(coding: Coding, made: &OneBlock<'_>) -> Self {
        Self {
            coding,
            first_complement_at: made.first_complement_at,
            is_damaged: made.ended.is_damage(),
            packed_bytes_used: made.read.length,
        }
    }
}

pub fn first_block_holds_a_script(
    installer: &Object<'_>,
    header: &FirstHeader,
    context: &mut ModuleContext,
) -> Result<bool, ModuleError> {
    let Some(beyond) = context.beyond_the_reference() else {
        return Ok(false);
    };
    let installer = read_beyond_the_reference(installer, &beyond);
    let mut walk = BlockByBlock::as_written(*header);
    let Some(block) = walk.block_at(FIRST_HEADER_BYTES, &installer)? else {
        return Ok(false);
    };
    let mut holds_one = |bytes: Object<'_>, files_start_at| {
        let holds_a_file_at = |at| {
            let block = walk.block_at(at, &installer)?;
            Ok(block.is_some_and(|block| !block.is_cut_short))
        };
        match bytes.window(0, u64::from(header.header_length)) {
            Some(header) => {
                holds_a_script_that_extracts(&header, files_start_at, &beyond, holds_a_file_at)
                    .map_err(Into::into)
            }
            None => Ok(false),
        }
    };
    if !block.is_packed {
        let bytes = installer.window(block.window.offset, block.window.length);
        let files_start_at = taken_up_to(block.window, header.header_length);
        return bytes.map_or(Ok(false), |bytes| holds_one(bytes, files_start_at));
    }
    let coding = coding_at(&installer, block.window)?;
    let window_left = WindowLeft::default();
    let when = WhenItDoesNotFit::IsRefused;
    let made = decode(
        &installer,
        block.window,
        coding,
        &window_left,
        when,
        &beyond,
    )?;
    match (made.ended, made.kept) {
        (BlockEnd::OfTheStream(_), Some(kept)) => {
            let files_start_at = read_on_from(block.window, made.read.length);
            holds_one(Object::kept(kept, installer.work()), files_start_at)
        }
        (BlockEnd::OfTheStream(_), None) => Ok(false),
        (BlockEnd::Refused(_) | BlockEnd::PastTheMostWritten, _) => Ok(true),
    }
}

pub fn coding_at(installer: &Object<'_>, window: ObjectWindow) -> Result<Coding, InputError> {
    let mut first_bytes = [0; FIRST_BYTES_LOOKED_AT];
    let present = installer
        .length()
        .saturating_sub(window.offset)
        .min(window.length);
    let present = usize::try_from(present).unwrap_or(usize::MAX);
    let present = present.min(first_bytes.len());
    let first_bytes = first_bytes.get_mut(..present).unwrap_or_default();
    installer.read_at(window.offset, first_bytes)?;
    Ok(Coding::of_a_block_starting_with(first_bytes))
}

fn decoded<'o>(kept: Rc<dyn ObjectBytes>, from: ReadFrom) -> PartBytes<'o> {
    PartBytes::Decoded {
        kept,
        from,
        ended: DecodingEnd::WhereTheFormatEndsIt,
    }
}

fn holds_too_little(window: ObjectWindow, context: &ModuleContext) {
    if let Some(accounts) = context.accounts() {
        accounts.read_as_structure(window);
    }
}

const fn all_but_a_few_bytes(window: ObjectWindow, read: ObjectWindow) -> ObjectWindow {
    if window.length.saturating_sub(read.length) <= LARGEST_OBJECT_LEFT_UNSCANNED {
        window
    } else {
        read
    }
}
