use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::{
    hand_on_beyond_the_reference, read_beyond_the_reference, refused,
};
use crate::byte_store::StoreError;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::deflate_decoder::{StoredLengths, WindowLeft};
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow, PartBytes};
use crate::nullsoft_installer::compression::{COMPRESSED, Coding, FIRST_BYTES_LOOKED_AT};
use crate::nullsoft_installer::first_header::{FIRST_HEADER_BYTES, FirstHeader};
use crate::nullsoft_installer::in_place::inflated_in_place;
use crate::nullsoft_installer::length_words::{LengthWords, WORD_BYTES};
use crate::nullsoft_installer::one_block::{BlockEnd, OneBlock, WhenItDoesNotFit, decode};
use crate::nullsoft_installer::parts::{
    FileIs, HeaderBlock, Ready, as_it_lies, holds_nothing, read_from, reads_as_nothing_here,
};
use crate::object::Object;

const UNITS_FOR_A_BLOCK: u64 = 8;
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
    to_read_by_itself: Option<ReadOnce>,
}

struct TheReferencesWalk {
    coding: Coding,
    left: u32,
    window: WindowLeft,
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
    file: FileIs,
}

struct ReadOnce {
    block: Block,
    before: Option<Reading>,
}

#[derive(Debug, Clone, Copy)]
struct Reading {
    coding: Coding,
    first_complement_at: Option<u64>,
    is_damaged: bool,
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
            }),
            own: None,
            to_read_by_itself: None,
        }
    }

    pub fn as_written(header: FirstHeader) -> Self {
        Self {
            the_references: None,
            ..Self::as_both_read(Coding::Bzip2, header)
        }
    }

    pub fn goes_on<'o>(
        &mut self,
        installer: &Object<'o>,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<bool, ModuleError> {
        if let Some(ReadOnce { block, before }) = self.to_read_by_itself.take() {
            if before.is_some() && matches!(context.last_part(), Some(PartOutcome::Refused(_))) {
                self.the_references = None;
            }
            self.read_as_written(block, before, installer, header_block, context, ready)?;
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
        let block = Block {
            window: is_written.unwrap_or(window),
            is_packed: word & COMPRESSED != 0,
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
        if is_written.is_some() {
            self.to_read_by_itself = Some(ReadOnce { block, before });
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
    ) -> Result<Option<Reading>, ModuleError> {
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
            return Ok(Some(Reading::sound(coding)));
        }
        let owed = context.content_owed();
        let window_left = std::mem::take(&mut walk.window);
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
        walk.window = made.window_left.unwrap_or_default();
        match made.ended {
            BlockEnd::Refused(limit) => {
                context.left_out_under(limit).settles(owed);
                return Ok(None);
            }
            BlockEnd::PastTheMostWritten => {
                let room = context.room_to_decode().unwrap_or(u64::MAX);
                if room >= LEAST_ROOM_THAT_ENDS_THE_REFERENCES_WALK {
                    self.the_references = None;
                }
                let limit = context
                    .admit(made.length)
                    .err()
                    .unwrap_or(Limit::LargestFile);
                context.left_out_under(limit).settles(owed);
                return Ok((limit == Limit::LargestFile).then_some(Reading::sound(coding)));
            }
            BlockEnd::OfTheStream(_) => {}
        }
        let is_as_written = own.is_some_and(|own| own.is_the_same_form_as(coding));
        match made.kept {
            Some(kept) if block.file.is_handed_on_at(made.length) => {
                let from = if is_as_written {
                    read_from(all_but_a_few_bytes(block.window, made.read), context)
                } else {
                    ReadFrom::BytesOtherPartsHold
                };
                block.is_the_header(header_block, &kept);
                let bytes = decoded(kept, from);
                let part = block.file.part(bytes, FoundBy::TheReference);
                ready.push_back(owed.handed_on_as(part));
            }
            _ if is_as_written => {
                holds_too_little(block.window, context);
                holds_nothing(owed);
            }
            _ => reads_as_nothing_here(owed),
        }
        Ok(Some(reading))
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
                let is_damaged = match reading.first_complement_at {
                    Some(at) => {
                        let with = Coding::Deflate(StoredLengths::WithTheirComplements);
                        let again = beyond.decoded(block, with, at)?;
                        reading.is_damaged && again.is_damaged
                    }
                    None => reading.is_damaged,
                };
                if is_damaged {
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
    fn decoded(
        &mut self,
        block: Block,
        coding: Coding,
        known_already: u64,
    ) -> Result<Reading, ModuleError> {
        let mut reading = Reading::sound(coding);
        let installer = self.installer;
        let header_block = &mut *self.header_block;
        hand_on_beyond_the_reference(self.context, self.ready, holds_nothing, |beyond| {
            let installer = read_beyond_the_reference(installer, beyond);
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
            if made.length <= known_already || !block.file.is_handed_on_at(made.length) {
                return Ok(None);
            }
            let read = all_but_a_few_bytes(block.window, made.read);
            let bytes = match (made.kept, coding) {
                (Some(kept), _) => {
                    block.is_the_header(header_block, &kept);
                    decoded(kept, read_from(read, beyond))
                }
                (None, Coding::Deflate(stored_lengths)) => PartBytes::Regenerable(Box::new(
                    inflated_in_place(&installer, block.window, stored_lengths, made.length, {
                        let mut lies = WhereItLies::noted_in(beyond.accounts());
                        lies.read_on_from(read);
                        lies
                    }),
                )),
                (None, _) => return Ok(None),
            };
            Ok(Some(block.file.part(bytes, FoundBy::DebarAlone)))
        })?;
        Ok(reading)
    }
}

impl Block {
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
        }
    }

    fn of(coding: Coding, made: &OneBlock) -> Self {
        Self {
            coding,
            first_complement_at: made.first_complement_at,
            is_damaged: made.ended.is_damage(),
        }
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
