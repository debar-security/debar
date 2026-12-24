use std::collections::VecDeque;
use std::ops::Range;

use debar_image::FoundBy;

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom};
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::context::{ModuleContext, PartOutcome, UnprovedExtraContent};
use crate::egg::as_the_format_states_it::{self as stated, Bytes, Holder};
use crate::egg::as_the_reference_reads_it::{self as listed, Step};
use crate::egg::block_decoding::STORED;
use crate::egg::blocks_of_a_file::{
    AsStated, Assembled, Given, StatedBlock, Unproved, UpTo, as_the_format_states_them,
    as_the_reference_reads_them, next_block,
};
use crate::egg::listed_files::{
    Beside, FormatFiles, Found, ReferenceFile, ReferenceReading, StatedFile,
    next_file_of_the_reference, reading_of,
};
use crate::egg::solid_files::{Sliced, SolidFile, SolidFiles};
use crate::egg::texts::{name_tested, text_of};
use crate::facts::{EncryptedContent, Fact};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::window_digest::crc_of;

const UNITS_FOR_A_RUN_OF_FILES: u64 = 256;

pub struct Files<'o> {
    archive: Object<'o>,
    opened: bool,
    comments_at: Option<listed::Place>,
    comments_read: Range<u64>,
    reference_at: Option<listed::Place>,
    listed: Option<ReferenceFile>,
    position: u64,
    format: Option<FormatFiles>,
    stated: Option<StatedFile>,
    solid_files_at: Option<stated::Place>,
    solid: Option<SolidFiles>,
    owed_for_the_run: Option<ContentOwed>,
    tested: Option<Tested>,
    read_again: Option<ReadAgain>,
    pending: VecDeque<ModuleOutput<'o>>,
    awaiting_the_references_part: bool,
}

#[derive(Debug, Clone, Copy)]
struct Tested {
    file: ReferenceFile,
    stated: Option<StatedFile>,
}

struct ReadAgain {
    stated: StatedFile,
    owed: ContentOwed,
}

impl<'o> Files<'o> {
    pub const fn of(archive: Object<'o>) -> Self {
        Self {
            archive,
            opened: false,
            comments_at: None,
            comments_read: 0..0,
            reference_at: None,
            listed: None,
            position: 0,
            format: Some(FormatFiles::from_the_start()),
            stated: None,
            solid_files_at: None,
            solid: None,
            owed_for_the_run: None,
            tested: None,
            read_again: None,
            pending: VecDeque::new(),
            awaiting_the_references_part: false,
        }
    }
}

impl<'o> PartSource<'o> for Files<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_the_references_part)
            && let Some(PartOutcome::Refused(limit)) = context.last_part()
        {
            self.the_reference_stops_at(limit);
        }
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            if let Some(tested) = self.tested.take() {
                if let Some(part) = self.after_the_test(tested, context)? {
                    self.awaiting_the_references_part = true;
                    return Ok(Some(part));
                }
                continue;
            }
            if let Some(ReadAgain { stated, owed }) = self.read_again.take() {
                self.file_as_stated(stated, owed, context)?;
                continue;
            }
            if self.solid.is_some() {
                self.next_solid_file(context)?;
                continue;
            }
            if !self.opened {
                self.open()?;
                continue;
            }
            if let Some(place) = self.comments_at {
                self.comments_at = self.next_comment(place)?;
                continue;
            }
            if !self.next_file(context)? {
                return Ok(None);
            }
        }
    }
}

impl<'o> Files<'o> {
    fn open(&mut self) -> Result<(), ModuleError> {
        self.opened = true;
        if let Some(ReferenceReading {
            starts_at,
            ends_at,
            sees_files,
        }) = reading_of(&self.archive)?
        {
            self.comments_at = Some(starts_at);
            self.comments_read = starts_at.at..ends_at;
            self.reference_at = sees_files.then_some(starts_at);
        }
        Ok(())
    }

    fn the_reference_stops_at(&mut self, limit: Limit) {
        self.comments_at = None;
        self.reference_at = None;
        self.listed = None;
        if limit != Limit::LargestFile {
            self.nothing_more_is_read();
        }
    }

    fn nothing_more_is_read(&mut self) {
        self.comments_at = None;
        self.reference_at = None;
        self.listed = None;
        self.format = None;
        self.stated = None;
        self.solid = None;
        self.read_again = None;
        self.pending.clear();
    }

    fn next_comment(&mut self, place: listed::Place) -> Result<Option<listed::Place>, ModuleError> {
        let (step, next) = listed::step_at(&self.archive, place)?;
        match step {
            Step::File(_) | Step::Block(_) => {}
            Step::TheEnd | Step::GivenUp => return Ok(None),
            Step::Comment(comment) => {
                let text = text_of(&self.archive, comment)?;
                if text.length > 0 {
                    self.pending.push_back(ModuleOutput::Part(child(
                        FoundBy::TheReference,
                        window(text),
                    )));
                }
                if text.length < comment.stored.length {
                    self.pending.push_back(ModuleOutput::Part(child(
                        FoundBy::DebarAlone,
                        window(comment.stored),
                    )));
                }
            }
        }
        Ok(Some(next))
    }

    fn next_file(&mut self, context: &mut ModuleContext) -> Result<bool, ModuleError> {
        if self.listed.is_none()
            && let Some(place) = self.reference_at.take()
        {
            self.listed = next_file_of_the_reference(&self.archive, place)?;
            self.reference_at = self.listed.map(|file| file.next_file_at);
        }
        if self.stated.is_none() && self.format.is_some() {
            let archive = read_beyond_the_reference(&self.archive, context);
            let found = self
                .format
                .as_mut()
                .map_or(Ok(Found::Nothing), |files| files.next(&archive))
                .map_err(ModuleError::Input);
            match contained_beyond_the_reference(found, context)? {
                Some(Found::File(stated)) => self.stated = Some(stated),
                Some(Found::Beside(beside)) => {
                    self.beside_the_files(beside, context);
                    return Ok(true);
                }
                Some(Found::Nothing) | None => self.format = None,
            }
        }
        let same = match (&self.listed, &self.stated) {
            (None, None) => return Ok(false),
            (Some(listed), Some(stated)) => {
                match stated.starts_at.cmp(&listed.file.head.record_at) {
                    std::cmp::Ordering::Less => {
                        self.only_the_stated(context)?;
                        return Ok(true);
                    }
                    std::cmp::Ordering::Equal => true,
                    std::cmp::Ordering::Greater => false,
                }
            }
            (None, Some(_)) => {
                self.only_the_stated(context)?;
                return Ok(true);
            }
            (Some(_), None) => false,
        };
        let Some(file) = self.listed.take() else {
            return Ok(true);
        };
        let stated = if same { self.stated.take() } else { None };
        self.test(Tested { file, stated }, context)?;
        Ok(true)
    }

    fn only_the_stated(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        match self.stated.take() {
            Some(stated) => self.file_as_stated(stated, context.content_owed(), context),
            None => Ok(()),
        }
    }

    fn beside_the_files(&mut self, beside: Beside, context: &mut ModuleContext) {
        match beside {
            Beside::SeveralVolumes => context.reached_beyond_the_reference(Limit::MissingVolume),
            Beside::SolidFilesWithoutTheirBytes => {
                self.solid_files_at = None;
                context.reached_beyond_the_reference(Limit::DamagedStructure);
            }
            Beside::Unreadable
            | Beside::Comment {
                bytes: Bytes::InsideAnUnreadableRecord,
                ..
            } => context.reached_beyond_the_reference(Limit::DamagedStructure),
            Beside::Comment {
                encrypted: true, ..
            } => context.reached_beyond_the_reference(Limit::EncryptedExtraContent),
            Beside::Comment { stored, of, .. } => {
                let handed_on =
                    of == Holder::TheArchive && self.comments_read.contains(&stored.offset);
                if !handed_on && stored.length > 0 {
                    self.pending.push_back(ModuleOutput::Part(child(
                        FoundBy::DebarAlone,
                        window(stored),
                    )));
                }
            }
        }
    }

    fn test(&mut self, tested: Tested, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let Tested { file, stated } = tested;
        let Some(name) = file.file.name else {
            self.reference_at = None;
            self.is_read_again(stated, context);
            return Ok(());
        };
        self.position = self.position.saturating_add(1);
        let name = name_tested(&self.archive, name)?;
        if name.cut {
            context.reached_silently(Limit::DamagedStructure);
        }
        let (packed, unpacked) = if file.in_a_solid_archive {
            (0, file.file.head.length)
        } else {
            (file.blocks.packed, file.blocks.unpacked)
        };
        self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
            name: Some(name.bytes),
            compressed_size: packed,
            real_size: unpacked,
            encrypted: file.file.encrypted,
            position: self.position,
        }));
        if file.file.encrypted {
            self.pending.push_back(ModuleOutput::Fact(Fact::Encrypted {
                content: EncryptedContent::Archive,
                decryptable: false,
            }));
        }
        self.tested = Some(tested);
        Ok(())
    }

    fn after_the_test(
        &mut self,
        tested: Tested,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Tested { file, stated } = tested;
        if context.files_left() == Some(0) {
            context.reached(Limit::MostFiles);
            self.nothing_more_is_read();
            return Ok(None);
        }
        if file.file.is_a_directory() {
            self.is_read_again(stated, context);
            return Ok(None);
        }
        let unpacked = if file.in_a_solid_archive {
            file.file.head.length
        } else {
            file.blocks.unpacked
        };
        if let Err(limit) = context.admit(unpacked) {
            let owed = context.content_owed();
            context.left_out_under(limit).settles(owed);
            if file.in_a_solid_archive {
                self.is_read_again(stated, context);
            } else if !matches!(limit, Limit::LargestFile | Limit::LargestScan) {
                self.nothing_more_is_read();
            }
            return Ok(None);
        }
        if file.file.encrypted {
            let owed = context.content_owed();
            context.left_out_under(Limit::Encrypted).settles(owed);
            return Ok(None);
        }
        if file.in_a_solid_archive {
            self.is_read_again(stated, context);
            return Ok(None);
        }
        if file.blocks.count == 0 {
            if file.file.head.length > 0 {
                context.reached_silently(Limit::DamagedStructure);
            }
            self.is_read_again(stated.filter(|stated| stated.blocks.count > 0), context);
            return Ok(None);
        }
        self.file_of_blocks(&file, stated, context)
    }

    fn file_of_blocks(
        &mut self,
        file: &ReferenceFile,
        stated: Option<StatedFile>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let owed = context.content_owed();
        let length_holds = file.blocks.unpacked == file.file.head.length;
        if let Some(stored) = self.only_block_stored(file)? {
            let proved = crc_of(&self.archive, stored.data)? == stored.crc;
            if !proved || !length_holds {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(Some(
                owed.handed_on_as(child(FoundBy::TheReference, window(stored.data))),
            ));
        }
        if file.blocks.some_method_is_beyond_the_reference {
            self.reading_as_stated(stated, owed, context);
            return Ok(None);
        }
        let read = as_the_reference_reads_them(&self.archive, file.blocks_at, context)?;
        let stated = stated.filter(|_| read.leaves_bytes_out);
        match read.given {
            Given::Refused(limit) => {
                context.reached(limit);
                context.left_out_under(limit).settles(owed);
                self.the_reference_stops_at(limit);
                Ok(None)
            }
            Given::Nothing => {
                self.reading_as_stated(stated, owed, context);
                Ok(None)
            }
            Given::Assembled(assembled) => {
                let ended = if assembled.each_block_is_proved || stated.is_some() {
                    DecodingEnd::WhereTheFormatEndsIt
                } else {
                    DecodingEnd::BeforeIt
                };
                if stated.is_some() {
                    self.is_read_again(stated, context);
                } else if !assembled.each_block_is_proved || !length_holds {
                    context.reached_silently(Limit::DamagedStructure);
                }
                Ok(Some(owed.handed_on_as(child(
                    FoundBy::TheReference,
                    decoded(assembled, ended),
                ))))
            }
        }
    }

    fn reading_as_stated(
        &mut self,
        stated: Option<StatedFile>,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) {
        match stated {
            Some(stated) => self.read_again = Some(ReadAgain { stated, owed }),
            None => context
                .left_out_under(Limit::DamagedStructure)
                .settles(owed),
        }
    }

    fn is_read_again(&mut self, stated: Option<StatedFile>, context: &ModuleContext) {
        self.read_again = stated.map(|stated| ReadAgain {
            stated,
            owed: context.content_owed(),
        });
    }

    fn only_block_stored(&self, file: &ReferenceFile) -> Result<Option<Stored>, ModuleError> {
        if file.blocks.count != 1 {
            return Ok(None);
        }
        let mut place = file.blocks_at;
        loop {
            let (step, next) = listed::step_at(&self.archive, place)?;
            place = next;
            return Ok(match step {
                Step::Comment(_) => continue,
                Step::Block(block) if block.method == STORED && block.packed == block.unpacked => {
                    Some(Stored {
                        data: block.data_present_in(&self.archive),
                        crc: block.crc,
                    })
                }
                Step::Block(_) | Step::File(_) | Step::TheEnd | Step::GivenUp => None,
            });
        }
    }

    fn file_as_stated(
        &mut self,
        stated: StatedFile,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if stated.in_a_solid_archive {
            return self.file_in_a_solid_archive(stated, owed, context);
        }
        let length = stated.head.map(|head| head.length);
        let length_holds = length.is_none_or(|length| length == stated.blocks.unpacked);
        if stated.blocks.count == 0 {
            if !length_holds {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
            }
            holds_no_bytes(owed);
            return Ok(());
        }
        if stated.encrypted {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::EncryptedExtraContent)
                .settles(owed);
            return Ok(());
        }
        if is_larger_than_any_file(stated.blocks.unpacked, context) {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::LargestFile)
                .settles(owed);
            return Ok(());
        }
        let archive = read_beyond_the_reference(&self.archive, context);
        let stored = match next_block(&archive, stated.blocks_at) {
            Ok(Some(StatedBlock {
                block,
                bytes: Bytes::ReadHere,
                ..
            })) if stated.blocks.count == 1
                && block.method == STORED
                && block.packed == block.unpacked
                && !block.is_cut_short_in(&archive) =>
            {
                Ok(Some(Stored {
                    data: block.data_present_in(&archive),
                    crc: block.crc,
                }))
            }
            Ok(_) => Ok(None),
            Err(error) => Err(ModuleError::Input(error)),
        };
        let read = stored.and_then(|stored| match stored {
            Some(stored) if crc_of(&archive, stored.data)? == stored.crc => {
                Ok(Read::Stored(stored.data))
            }
            Some(_) | None => as_the_format_states_them(
                &archive,
                stated.blocks_at,
                unproved_in(context),
                UpTo::TheLastBlock,
                context,
            )
            .map(|read| Read::Assembled(Box::new(read))),
        });
        let mut proved_to_hold_no_bytes = None;
        let (bytes, left_out) = match contained_beyond_the_reference(read, context)? {
            Some(Read::Stored(data)) => (Some(window(data)), None),
            Some(Read::Assembled(read)) => {
                proved_to_hold_no_bytes = read.proved_to_hold_no_bytes;
                let bytes = read.assembled.map(|assembled| {
                    let ended = if assembled.each_block_is_proved {
                        DecodingEnd::WhereTheFormatEndsIt
                    } else {
                        DecodingEnd::BeforeIt
                    };
                    decoded(assembled, ended)
                });
                (bytes, read.left_out)
            }
            None => (None, Some(Limit::ExtraContentFailed)),
        };
        if let Some(limit) = left_out.or((!length_holds).then_some(Limit::DamagedStructure)) {
            context.reached_beyond_the_reference(limit);
        }
        match (bytes, left_out) {
            (Some(bytes), _) => self
                .pending
                .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, bytes))),
            (None, Some(limit)) => context
                .left_out_where_found(FoundBy::DebarAlone, limit)
                .settles(owed),
            (None, None) => {
                if let (Some(accounts), Some(lies)) = (context.accounts(), proved_to_hold_no_bytes)
                {
                    accounts.scanned(lies);
                }
                holds_no_bytes(owed);
            }
        }
        Ok(())
    }

    fn file_in_a_solid_archive(
        &mut self,
        stated: StatedFile,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let files_at =
            *self
                .solid_files_at
                .get_or_insert(stated::Place::at_the_file_of_a_solid_archive(
                    stated.starts_at,
                ));
        if stated.blocks.count == 0 {
            holds_no_bytes(owed);
            return Ok(());
        }
        self.solid_files_at = None;
        if is_larger_than_any_file(stated.blocks.unpacked, context) {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::LargestFile)
                .settles(owed);
            return Ok(());
        }
        let archive = read_beyond_the_reference(&self.archive, context);
        let read = as_the_format_states_them(
            &archive,
            stated.blocks_at,
            unproved_in(context),
            UpTo::TheFirstUnprovedBlock,
            context,
        )
        .and_then(|read| {
            archive
                .work()
                .charge_within_the_budget(UNITS_FOR_A_RUN_OF_FILES)?;
            Ok(read)
        });
        let Some(AsStated {
            assembled,
            left_out,
            ..
        }) = contained_beyond_the_reference(read, context)?
        else {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::ExtraContentFailed)
                .settles(owed);
            return Ok(());
        };
        let limit = if stated.encrypted {
            Limit::EncryptedExtraContent
        } else {
            left_out.unwrap_or(Limit::DamagedStructure)
        };
        if left_out.is_some() || assembled.is_none() {
            context.reached_beyond_the_reference(limit);
        }
        let Some(assembled) = assembled else {
            context
                .left_out_where_found(FoundBy::DebarAlone, limit)
                .settles(owed);
            return Ok(());
        };
        let run = context.decoded_run(assembled.kept.length());
        run.was_decoded_from(assembled.lies, DecodingEnd::WhereTheFormatEndsIt);
        self.owed_for_the_run = Some(owed);
        self.solid = Some(SolidFiles {
            run,
            kept: assembled.kept,
            files_at,
            blocks_start_at: stated.blocks_at.at,
            at: 0,
        });
        Ok(())
    }

    fn next_solid_file(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let Some(solid) = &mut self.solid else {
            return Ok(());
        };
        let archive = read_beyond_the_reference(&self.archive, context);
        let sliced = solid.next(&archive).map_err(ModuleError::Input);
        let file = match contained_beyond_the_reference(sliced, context)? {
            Some(Sliced::File(file)) => file,
            Some(Sliced::OfNoListedFile(file)) => {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
                file
            }
            Some(Sliced::LacksBytes) => {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
                return Ok(());
            }
            Some(Sliced::Nothing) | None => {
                self.solid = None;
                return Ok(());
            }
        };
        let SolidFile { kept, window } = file;
        let part = child(
            FoundBy::DebarAlone,
            PartBytes::Decoded {
                kept,
                from: ReadFrom::ARun {
                    run: solid.run.clone(),
                    window,
                },
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
        );
        let owed = self
            .owed_for_the_run
            .take()
            .unwrap_or_else(|| context.content_owed());
        self.pending.push_back(owed.handed_on_as(part));
        Ok(())
    }
}

fn is_larger_than_any_file(unpacked: u64, context: &ModuleContext) -> bool {
    context
        .largest_file()
        .is_some_and(|largest| unpacked > largest)
}

fn holds_no_bytes(owed: ContentOwed) {
    owed.was_never_of_this_format("a file of no bytes");
}

struct Stored {
    data: ObjectWindow,
    crc: u32,
}

enum Read {
    Stored(ObjectWindow),
    Assembled(Box<AsStated>),
}

fn unproved_in(context: &ModuleContext) -> Unproved {
    match context.unproved_extra_content() {
        UnprovedExtraContent::LeftOut => Unproved::LeftOut,
        UnprovedExtraContent::Scanned => Unproved::TakenToo,
    }
}

fn decoded<'o>(assembled: Assembled, ended: DecodingEnd) -> PartBytes<'o> {
    PartBytes::Decoded {
        kept: assembled.kept,
        from: ReadFrom::TheObject(Box::new(assembled.lies)),
        ended,
    }
}

const fn window<'o>(window: ObjectWindow) -> PartBytes<'o> {
    PartBytes::Window {
        offset: window.offset,
        length: window.length,
    }
}

const fn child(found_by: FoundBy, bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}
