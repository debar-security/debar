use debar_image::FoundBy;
use debar_matching::ByteWork;
use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::StoreError;
use crate::context::{ModuleContext, PartOutcome, UnprovedExtraContent};
use crate::facts::{EncryptedContent, Fact};
use crate::held_bytes::bytes_held_by;
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::rar::comment_text::{RegeneratedCommentText, comment_text, conversion_of};
use crate::rar::entry_production::{Decoded, larger_than_the_room};
use crate::rar::extraction_proof::{ExtractionProof, proof_is_wanted, proof_of};
use crate::rar::headers::{
    BlockKind, CommentCheck, CommentData, Content, Decoder, EntryData, EntryKind, FileHeader,
    Format, LARGEST_COMMENT_READ, MainHeader, Obscured, OldStyleComment, Rar4Compression,
    Rar4Method, Rar5Compression, Read, Refusal, ServiceData,
};
use crate::rar::marker::{Opening, Search, archive_opening, search};
use crate::rar::present::{bytes_present, crc32_of_present};
use crate::rar::rar3_files::{CommentKept, Rar3ArchiveDecoder};
use crate::rar::rar5_files::ArchiveDecoder;
use crate::rar::{rar4_headers, rar5_headers, rar14_headers};

pub struct Entries<'o> {
    object: Object<'o>,
    state: State,
    pending: VecDeque<ModuleOutput<'o>>,
    tested: Option<FileHeader>,
    awaiting_a_part: bool,
    by_the_reference: Decoders,
    beyond_the_reference: Decoders,
    last_decoded_by: Option<FoundBy>,
}

struct Decoders {
    rar5: ArchiveDecoder,
    rar3: Rar3ArchiveDecoder,
}

impl Decoders {
    const fn new(decoded_by: FoundBy) -> Self {
        Self {
            rar5: ArchiveDecoder::new(decoded_by),
            rar3: Rar3ArchiveDecoder::new(),
        }
    }
}

enum State {
    Unopened,
    Walking(Walk),
    Finished,
}

#[derive(Clone, Copy)]
struct Walk {
    format: Format,
    at: u64,
    main: Option<MainHeader>,
    comment: CommentState,
    position: u64,
    broken_while_opening: bool,
    last_block_proved_whole: bool,
    found_by: FoundBy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentState {
    StillLooking,
    Held(CommentData),
    Settled,
}

impl<'o> Entries<'o> {
    pub const fn new(object: Object<'o>) -> Self {
        Self {
            object,
            state: State::Unopened,
            pending: VecDeque::new(),
            tested: None,
            awaiting_a_part: false,
            by_the_reference: Decoders::new(FoundBy::TheReference),
            beyond_the_reference: Decoders::new(FoundBy::DebarAlone),
            last_decoded_by: None,
        }
    }
}

impl<'o> PartSource<'o> for Entries<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_a_part)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.finish();
            self.pending.clear();
        }
        loop {
            if let Some(output) = self.pending.pop_front() {
                self.awaiting_a_part = matches!(output, ModuleOutput::Part(_));
                return Ok(Some(output));
            }
            if let Some(file) = self.tested.take() {
                let read = self.after_the_test(&file, context);
                self.ended_if_the_walk_beyond_the_reference_fails(read, context)?;
                continue;
            }
            match self.state {
                State::Finished => return Ok(None),
                State::Unopened => self.open(context)?,
                State::Walking(walk) => {
                    let read = self.next_block(walk, context);
                    self.ended_if_the_walk_beyond_the_reference_fails(read, context)?;
                }
            }
        }
    }
}

impl<'o> Entries<'o> {
    fn finish(&mut self) {
        self.state = State::Finished;
        self.tested = None;
    }

    fn walk_mut(&mut self) -> Option<&mut Walk> {
        match &mut self.state {
            State::Walking(walk) => Some(walk),
            State::Unopened | State::Finished => None,
        }
    }

    fn open(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        self.state = State::Finished;
        let (opened, found_by) = match search(&self.object)? {
            Search::Opened(opened) => (opened, FoundBy::TheReference),
            Search::PastTheReferenceSearch(marker) => {
                self.read_beyond_the_reference(context);
                let opened = archive_opening(&self.object, marker);
                match contained_beyond_the_reference(FoundBy::DebarAlone, opened, context)? {
                    Some(opened) => (opened, FoundBy::DebarAlone),
                    None => return Ok(()),
                }
            }
        };
        match opened {
            Opening::Archive { format, blocks_at } => {
                self.state = State::Walking(Walk {
                    format,
                    at: blocks_at,
                    main: None,
                    comment: CommentState::StillLooking,
                    position: 0,
                    broken_while_opening: false,
                    last_block_proved_whole: false,
                    found_by,
                });
            }
            Opening::LaterFormat => {
                self.not_scanned_where_found(NotScanned::LaterFormat, found_by, context);
            }
            Opening::CutShort | Opening::NotFound => {
                self.not_scanned_where_found(NotScanned::Damaged, found_by, context);
            }
        }
        Ok(())
    }

    fn next_block(&mut self, walk: Walk, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let read = match walk.format {
            Format::Rar14 => rar14_headers::block_at(&self.object, walk.at, walk.main.is_none())?,
            Format::Rar4 => rar4_headers::block_at(&self.object, walk.at)?,
            Format::Rar5 => rar5_headers::block_at(&self.object, walk.at)?,
        };
        let block = match read {
            Read::Block(block) => block,
            Read::EndOfFile => {
                if walk.main.is_none() {
                    self.not_scanned(NotScanned::Damaged, context);
                }
                self.settle_the_comment(context)?;
                self.finish();
                return Ok(());
            }
            Read::Refused(refusal) => {
                if let Some(walking) = self.walk_mut() {
                    walking.broken_while_opening |=
                        walk.position == 0 && refusal == Refusal::Broken;
                }
                self.not_scanned(NotScanned::Damaged, context);
                self.settle_the_comment(context)?;
                self.finish();
                return Ok(());
            }
        };
        let proved_whole = block.is_proved_whole_within(self.object.length());
        let whole = match walk.found_by {
            FoundBy::TheReference => block.is_whole_within(self.object.length()),
            FoundBy::DebarAlone => proved_whole,
        };
        if !whole {
            self.not_scanned(NotScanned::Damaged, context);
            if walk.found_by == FoundBy::DebarAlone {
                self.finish();
                return Ok(());
            }
        }
        let opening = walk.position == 0;
        if let Some(walking) = self.walk_mut() {
            walking.at = block.next_at;
            walking.broken_while_opening |= opening && !block.crc_holds;
            walking.last_block_proved_whole = proved_whole;
        }
        match block.kind {
            BlockKind::Main(main) => self.main_header(main, context),
            BlockKind::HeadersEncrypted => {
                self.not_scanned(NotScanned::Encrypted, context);
                self.finish();
            }
            BlockKind::End => {
                if walk.main.is_none() {
                    self.not_scanned(NotScanned::Damaged, context);
                }
                self.settle_the_comment(context)?;
                self.finish();
            }
            BlockKind::Other => {}
            BlockKind::Comment(_) | BlockKind::File(_) | BlockKind::ServiceData(_)
                if walk.main.is_none() =>
            {
                self.not_scanned(NotScanned::Damaged, context);
            }
            BlockKind::Comment(comment) => match walk.comment {
                CommentState::StillLooking => {
                    if let Some(walking) = self.walk_mut() {
                        walking.comment = CommentState::Held(comment);
                    }
                }
                CommentState::Held(_) | CommentState::Settled => {
                    if comment.data.packed_size != 0 {
                        self.not_scanned(NotScanned::ServiceData(ServiceData::Other), context);
                    }
                }
            },
            BlockKind::ServiceData(service) => {
                self.not_scanned(NotScanned::ServiceData(service), context);
            }
            BlockKind::File(file) => {
                self.settle_the_comment(context)?;
                self.file_header(file);
            }
        }
        Ok(())
    }

    fn settle_the_comment(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let Some(walk) = self.walk_mut() else {
            return Ok(());
        };
        let held = std::mem::replace(&mut walk.comment, CommentState::Settled);
        let (format, broken) = (walk.format, walk.broken_while_opening);
        if let CommentState::Held(comment) = held {
            self.comment(format, &comment, broken, context)?;
        }
        Ok(())
    }

    fn main_header(&mut self, main: MainHeader, context: &mut ModuleContext) {
        if main.headers_encrypted {
            self.not_scanned(NotScanned::Encrypted, context);
            self.finish();
            return;
        }
        let first = self.walk_mut().is_some_and(|walk| walk.main.is_none());
        if let Some(walk) = self.walk_mut() {
            walk.main = Some(main);
        }
        match main.old_style_comment {
            Some(old) if first => {
                let held = match old {
                    OldStyleComment::Readable(comment) => CommentState::Held(comment),
                    OldStyleComment::Refused => {
                        self.not_scanned(NotScanned::Damaged, context);
                        CommentState::Settled
                    }
                };
                if let Some(walk) = self.walk_mut() {
                    walk.comment = held;
                }
            }
            Some(OldStyleComment::Readable(comment)) => {
                if comment.data.packed_size != 0 {
                    self.not_scanned(NotScanned::ServiceData(ServiceData::Other), context);
                }
            }
            Some(OldStyleComment::Refused) => self.not_scanned(NotScanned::Damaged, context),
            None => {}
        }
    }

    fn file_header(&mut self, file: FileHeader) {
        let Some(walk) = self.walk_mut() else {
            return;
        };
        walk.position = walk.position.saturating_add(1);
        let (position, found_by) = (walk.position, walk.found_by);
        if found_by == FoundBy::TheReference {
            self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
                name: Some(file.name.clone()),
                compressed_size: file.data.packed_size,
                real_size: file.data.size_passed(),
                encrypted: file.encrypted(),
                position,
            }));
        }
        self.tested = Some(file);
    }

    fn comment(
        &mut self,
        format: Format,
        comment: &CommentData,
        broken_while_opening: bool,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if comment.opens_no_window && !broken_while_opening {
            self.not_scanned(NotScanned::Damaged, context);
            self.finish();
            return Ok(());
        }
        if comment.encrypted {
            self.not_scanned(NotScanned::Encrypted, context);
            return Ok(());
        }
        let (text, regenerable, found_by) = match comment.data.content {
            Content::Stored => {
                let Some(found_by) =
                    self.stored_comment_found_by(comment, broken_while_opening, context)?
                else {
                    return Ok(());
                };
                let Some(stored) = self.stored_comment(comment, found_by, context) else {
                    return Ok(());
                };
                let text = conversion_of(format, &stored)
                    .and_then(|conversion| Ok((comment_text(conversion, &stored)?, conversion)));
                let Some((text, conversion)) = contained_beyond_the_reference(
                    found_by,
                    text.map_err(ModuleError::Input),
                    context,
                )?
                else {
                    return Ok(());
                };
                (text, Some((stored, conversion)), found_by)
            }
            Content::Compressed(compressed_by @ (Decoder::Rar4(_) | Decoder::Rar5(_)))
            | Content::Refused(compressed_by @ (Decoder::Rar4(_) | Decoder::Rar5(_))) => {
                let Some(found_by) = self.compressed_comment_found_by(
                    comment,
                    compressed_by,
                    broken_while_opening,
                    context,
                ) else {
                    return Ok(());
                };
                let decoded = self.decoded_comment_text(comment, compressed_by, found_by, context);
                match contained_beyond_the_reference(found_by, decoded, context)? {
                    Some(CommentDecoded::Whole(text)) => (text, None, found_by),
                    Some(CommentDecoded::FailingItsCheck(text)) => {
                        self.not_scanned(NotScanned::Damaged, context);
                        if context.unproved_extra_content() == UnprovedExtraContent::LeftOut {
                            return Ok(());
                        }
                        (text, None, FoundBy::DebarAlone)
                    }
                    Some(CommentDecoded::NotDecoded(limits)) => {
                        for limit in limits {
                            context.reached_silently_where_found(found_by, limit);
                        }
                        return Ok(());
                    }
                    None => return Ok(()),
                }
            }
            Content::Compressed(Decoder::NothingDecoded)
            | Content::Refused(Decoder::NothingDecoded) => {
                if broken_while_opening || comment.refused_by_its_header {
                    self.not_scanned(NotScanned::Damaged, context);
                }
                self.not_scanned(NotScanned::UndecodedCompression, context);
                return Ok(());
            }
        };
        let length = u64::try_from(text.len()).unwrap_or(u64::MAX);
        let bytes = match (found_by, regenerable) {
            (FoundBy::TheReference, _)
                if bytes_held_by(&text) <= context.room_to_produce_a_part() =>
            {
                PartBytes::Produced(text)
            }
            (FoundBy::TheReference | FoundBy::DebarAlone, Some((stored, conversion))) => {
                PartBytes::Regenerable(Box::new(RegeneratedCommentText::new(
                    stored, conversion, length,
                )))
            }
            (FoundBy::TheReference | FoundBy::DebarAlone, None) => {
                match kept_in_the_store(&text, found_by, context)? {
                    Some(kept) => PartBytes::Kept(kept),
                    None => return Ok(()),
                }
            }
        };
        self.pending.push_back(ModuleOutput::Part(Part {
            bytes,
            role: PartRole::Child {
                kind: None,
                found_by,
            },
        }));
        Ok(())
    }

    fn compressed_comment_found_by(
        &mut self,
        comment: &CommentData,
        compressed_by: Decoder,
        broken_while_opening: bool,
        context: &mut ModuleContext,
    ) -> Option<FoundBy> {
        let unproved = if broken_while_opening || comment.refused_by_its_header {
            NotScanned::Damaged
        } else if compressed_by.decoded_by() == FoundBy::DebarAlone {
            NotScanned::Unproved
        } else {
            return Some(self.found_by());
        };
        self.not_scanned(unproved, context);
        (context.unproved_extra_content() != UnprovedExtraContent::LeftOut)
            .then_some(FoundBy::DebarAlone)
    }

    fn stored_comment_found_by(
        &mut self,
        comment: &CommentData,
        broken_while_opening: bool,
        context: &mut ModuleContext,
    ) -> Result<Option<FoundBy>, ModuleError> {
        if broken_while_opening || comment.refused_by_its_header || !self.check_holds(comment)? {
            self.not_scanned(NotScanned::Damaged, context);
            return Ok(
                (context.unproved_extra_content() != UnprovedExtraContent::LeftOut)
                    .then_some(FoundBy::DebarAlone),
            );
        }
        if self.object.length().saturating_sub(comment.data.at) < comment.data.length_stored() {
            self.not_scanned(NotScanned::Damaged, context);
        }
        Ok(Some(self.found_by()))
    }

    fn stored_comment(
        &self,
        comment: &CommentData,
        found_by: FoundBy,
        context: &ModuleContext,
    ) -> Option<Object<'o>> {
        let stored_length = self
            .object
            .length()
            .saturating_sub(comment.data.at)
            .min(comment.data.length_stored().min(LARGEST_COMMENT_READ));
        let stored = self.object.window(comment.data.at, stored_length)?;
        Some(match (found_by, context.work_beyond_the_reference()) {
            (FoundBy::DebarAlone, Some(work)) => stored.read_again_and_metered_by(work),
            (FoundBy::DebarAlone, None) | (FoundBy::TheReference, _) => stored,
        })
    }

    fn decoded_comment_text(
        &self,
        comment: &CommentData,
        compressed_by: Decoder,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<CommentDecoded, ModuleError> {
        let checked = !matches!(comment.check, CommentCheck::Unchecked);
        let archive = match (found_by, context.work_beyond_the_reference()) {
            (FoundBy::DebarAlone, Some(work)) => {
                self.object.clone().read_again_and_metered_by(work)
            }
            (FoundBy::DebarAlone, None) | (FoundBy::TheReference, _) => self.object.clone(),
        };
        let (archive, data) = if comment.obscured == Obscured::ByTheCommentKey {
            deobscured(&archive, &comment.data)?
        } else {
            (archive, comment.data)
        };
        let decoded = match compressed_by {
            Decoder::Rar4(compression) => Rar3ArchiveDecoder::new().decoded_comment(
                &archive,
                &data,
                Rar4Compression {
                    solid: false,
                    ..compression
                },
                if matches!(comment.check, CommentCheck::LowCrc16(_))
                    || comment.obscured == Obscured::ByTheCommentKey
                {
                    CommentKept::LastWrite
                } else {
                    CommentKept::EveryWrite
                },
                checked,
                context,
            )?,
            Decoder::Rar5(window) => ArchiveDecoder::new(found_by).decoded_comment(
                &archive,
                &comment.data,
                Rar5Compression {
                    solid: false,
                    ..window
                },
                checked,
                context,
            )?,
            Decoder::NothingDecoded => {
                return Ok(CommentDecoded::NotDecoded(vec![
                    Limit::UndecodedCompression,
                ]));
            }
        };
        if decoded.limits.contains(&Limit::UndecodedCompression) {
            return Ok(CommentDecoded::NotDecoded(vec![
                Limit::UndecodedCompression,
            ]));
        }
        if decoded.limits.contains(&Limit::LargestDecoderHistory) {
            return Ok(CommentDecoded::NotDecoded(vec![
                Limit::LargestDecoderHistory,
            ]));
        }
        let holds = match (comment.check, decoded.crc) {
            (CommentCheck::Unchecked, _) => true,
            (CommentCheck::Crc32(expected), Some(crc)) => crc == expected,
            (CommentCheck::LowCrc16(expected), Some(crc)) => crc & 0xffff == u32::from(expected),
            (CommentCheck::Crc32(_) | CommentCheck::LowCrc16(_), None) => false,
        };
        match decoded.text {
            Some(text) if holds && !decoded.dropped_by_the_reference => {
                for limit in decoded.limits {
                    context.reached_silently_where_found(found_by, limit);
                }
                Ok(CommentDecoded::Whole(text))
            }
            Some(text) => Ok(CommentDecoded::FailingItsCheck(text)),
            None => Ok(CommentDecoded::NotDecoded(vec![Limit::DamagedStructure])),
        }
    }

    fn check_holds(&self, comment: &CommentData) -> Result<bool, ModuleError> {
        let length = comment.data.length_stored().min(LARGEST_COMMENT_READ);
        let crc = || crc32_of_present(&self.object, comment.data.at, length);
        Ok(match comment.check {
            CommentCheck::Unchecked => true,
            CommentCheck::Crc32(expected) => crc()? == expected,
            CommentCheck::LowCrc16(expected) => crc()? & 0xffff == u32::from(expected),
        })
    }

    fn after_the_test(
        &mut self,
        file: &FileHeader,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let outcome = self.outcome_of(file, context)?;
        if names_a_missing_volume_beside(file, &outcome) {
            self.not_scanned(NotScanned::MissingVolume, context);
        }
        self.hand_on(outcome, context);
        Ok(())
    }

    fn outcome_of(
        &mut self,
        file: &FileHeader,
        context: &mut ModuleContext,
    ) -> Result<EntryOutcome, ModuleError> {
        if self.found_by() == FoundBy::DebarAlone {
            return self.outcome_beyond_the_reference(file, context);
        }
        if context.admit(0).is_err() {
            return Ok(EntryOutcome::WalkEnded);
        }
        let in_a_volume = match &self.state {
            State::Walking(walk) => walk.main.is_some_and(|main| main.volume),
            State::Unopened | State::Finished => false,
        };
        let walk_ends_or = |outcome: EntryOutcome| {
            if in_a_volume && file.split_after {
                EntryOutcome::SkippedWhereTheRequiredWalkEnds(outcome.not_scanned_because())
            } else {
                outcome
            }
        };
        if file.entry == EntryKind::Directory {
            return Ok(walk_ends_or(EntryOutcome::NothingToScan));
        }
        if context
            .admit_a_declared_size(file.data.declared_size)
            .is_err()
        {
            if file.encrypted() && file.entry == EntryKind::File {
                context.reached_silently(Limit::Encrypted);
            }
            return Ok(walk_ends_or(EntryOutcome::NotScanned(
                NotScanned::RefusedByALimit,
            )));
        }
        if file.encrypted() {
            return Ok(walk_ends_or(EntryOutcome::NotScanned(
                NotScanned::Encrypted,
            )));
        }
        if file.entry == EntryKind::Link {
            return Ok(EntryOutcome::NothingToScan);
        }
        if file.split_before || file.split_after {
            return Ok(EntryOutcome::NotScanned(NotScanned::MissingVolume));
        }
        self.content_outcome(file, context.room_to_decode(), context)
    }

    fn outcome_beyond_the_reference(
        &mut self,
        file: &FileHeader,
        context: &mut ModuleContext,
    ) -> Result<EntryOutcome, ModuleError> {
        match file.entry {
            EntryKind::File => {}
            EntryKind::Directory | EntryKind::Link => return Ok(EntryOutcome::NothingToScan),
        }
        if file.encrypted() {
            return Ok(EntryOutcome::NotScanned(NotScanned::Encrypted));
        }
        if file.split_before || file.split_after {
            return Ok(EntryOutcome::NotScanned(NotScanned::MissingVolume));
        }
        self.content_outcome(file, context.largest_file(), context)
    }

    fn main_header_solid(&self) -> bool {
        match &self.state {
            State::Walking(walk) => walk.main.is_some_and(|main| main.solid),
            State::Unopened | State::Finished => false,
        }
    }

    fn content_outcome(
        &mut self,
        file: &FileHeader,
        most_kept: Option<u64>,
        context: &mut ModuleContext,
    ) -> Result<EntryOutcome, ModuleError> {
        let header_proved =
            !proof_is_wanted(self.found_by(), context) || self.last_block_proved_whole();
        let outcome = match file.data.content {
            Content::Stored if proof_is_wanted(self.found_by(), context) => {
                self.stored_and_proved(file)?
            }
            Content::Stored => self.stored(file),
            Content::Compressed(compressed_by @ (Decoder::Rar4(_) | Decoder::Rar5(_)))
            | Content::Refused(compressed_by @ (Decoder::Rar4(_) | Decoder::Rar5(_))) => {
                self.decoded_file(file, compressed_by, most_kept, context)?
            }
            Content::Compressed(Decoder::NothingDecoded)
            | Content::Refused(Decoder::NothingDecoded) => {
                EntryOutcome::NotScanned(NotScanned::UndecodedCompression)
            }
        };
        if matches!(file.data.content, Content::Stored | Content::Compressed(_)) {
            self.by_the_reference.rar3.entry_extracted();
        }
        if file.data.content == Content::Stored {
            self.beyond_the_reference.rar3.entry_extracted();
        }
        Ok(if header_proved {
            outcome
        } else {
            unproved_by_its_header(outcome)
        })
    }

    fn decoded_file(
        &mut self,
        file: &FileHeader,
        compressed_by: Decoder,
        most_kept: Option<u64>,
        context: &mut ModuleContext,
    ) -> Result<EntryOutcome, ModuleError> {
        if compressed_by.decoded_by() == FoundBy::DebarAlone {
            return self.decoded_beyond_the_reference(file, compressed_by, context);
        }
        self.last_decoded_by = Some(FoundBy::TheReference);
        self.beyond_the_reference = Decoders::new(FoundBy::DebarAlone);
        let found_by = self.found_by();
        let archive = self.object.clone();
        let Some(decoded) = self.decoded_by(
            FoundBy::TheReference,
            &archive,
            file,
            compressed_by,
            most_kept,
            found_by,
            context,
        )?
        else {
            return Ok(EntryOutcome::NotScanned(NotScanned::UndecodedCompression));
        };
        if let Some(length) = decoded.larger_than_its_room {
            for limit in decoded.limits {
                context.reached_silently_where_found(found_by, limit);
            }
            return Ok(match found_by {
                FoundBy::TheReference => {
                    context.charge_noting_any_refusal(length);
                    EntryOutcome::SkippedWhereTheRequiredWalkEnds(Some(NotScanned::RefusedByALimit))
                }
                FoundBy::DebarAlone => {
                    context.reached_beyond_the_reference(larger_than_the_room(context));
                    EntryOutcome::WalkEnded
                }
            });
        }
        outcome_of_decoded(file, decoded, found_by, context)
    }

    fn decoded_beyond_the_reference(
        &mut self,
        file: &FileHeader,
        compressed_by: Decoder,
        context: &mut ModuleContext,
    ) -> Result<EntryOutcome, ModuleError> {
        if context.unproved_extra_content() == UnprovedExtraContent::LeftOut
            || (self.continues_a_stream(compressed_by)
                && self.last_decoded_by == Some(FoundBy::TheReference))
        {
            return Ok(EntryOutcome::NotScanned(NotScanned::Unproved));
        }
        self.last_decoded_by = Some(FoundBy::DebarAlone);
        let archive = match context.work_beyond_the_reference() {
            Some(work) => self.object.clone().read_again_and_metered_by(work),
            None => self.object.clone(),
        };
        let decoded = self.decoded_by(
            FoundBy::DebarAlone,
            &archive,
            file,
            compressed_by,
            context.largest_file(),
            FoundBy::DebarAlone,
            context,
        );
        self.beyond_the_reference.rar3.entry_extracted();
        let Some(decoded) = contained_beyond_the_reference(FoundBy::DebarAlone, decoded, context)?
        else {
            self.not_scanned(NotScanned::Unproved, context);
            return Ok(EntryOutcome::NothingToScan);
        };
        let Some(decoded) = decoded else {
            return Ok(EntryOutcome::NotScanned(NotScanned::UndecodedCompression));
        };
        if decoded.larger_than_its_room.is_some() {
            for limit in decoded.limits {
                context.reached_silently_where_found(FoundBy::DebarAlone, limit);
            }
            context.reached_beyond_the_reference(larger_than_the_room(context));
            self.not_scanned(NotScanned::Unproved, context);
            return Ok(EntryOutcome::NothingToScan);
        }
        Ok(
            match outcome_of_decoded(file, decoded, FoundBy::DebarAlone, context)? {
                scannable @ EntryOutcome::Decoded(..) => {
                    EntryOutcome::Unproved(NotScanned::Unproved, Box::new(scannable))
                }
                outcome => {
                    self.not_scanned(NotScanned::Unproved, context);
                    outcome
                }
            },
        )
    }

    fn continues_a_stream(&self, compressed_by: Decoder) -> bool {
        match compressed_by {
            Decoder::Rar4(Rar4Compression {
                method: Rar4Method::Rar15,
                ..
            }) => {
                self.main_header_solid()
                    && (self.by_the_reference.rar3.an_entry_was_extracted()
                        || self.beyond_the_reference.rar3.an_entry_was_extracted())
            }
            Decoder::Rar4(Rar4Compression { solid, .. })
            | Decoder::Rar5(Rar5Compression { solid, .. }) => solid,
            Decoder::NothingDecoded => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decoded_by(
        &mut self,
        chain: FoundBy,
        archive: &Object<'o>,
        file: &FileHeader,
        compressed_by: Decoder,
        most_kept: Option<u64>,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Option<Decoded>, ModuleError> {
        let main_header_solid = self.main_header_solid();
        let decoders = match chain {
            FoundBy::TheReference => &mut self.by_the_reference,
            FoundBy::DebarAlone => &mut self.beyond_the_reference,
        };
        Ok(Some(match compressed_by {
            Decoder::Rar4(compression) => {
                let solid = match compression.method {
                    Rar4Method::Rar15 => {
                        main_header_solid && decoders.rar3.an_entry_was_extracted()
                    }
                    Rar4Method::Rar20 | Rar4Method::Rar29 => compression.solid,
                };
                decoders.rar3.decoded(
                    archive,
                    &file.data,
                    Rar4Compression {
                        solid,
                        ..compression
                    },
                    most_kept,
                    found_by,
                    context,
                )?
            }
            Decoder::Rar5(window) => decoders
                .rar5
                .decoded(archive, &file.data, window, most_kept, found_by, context)?,
            Decoder::NothingDecoded => return Ok(None),
        }))
    }

    fn stored_and_proved(&self, file: &FileHeader) -> Result<EntryOutcome, ModuleError> {
        let outcome = self.stored(file);
        let present = match &outcome {
            EntryOutcome::Scanned(bytes) | EntryOutcome::CutShort(bytes) => *bytes,
            EntryOutcome::Decoded(..)
            | EntryOutcome::NothingToScan
            | EntryOutcome::NotScanned(_)
            | EntryOutcome::Unproved(..)
            | EntryOutcome::SkippedWhereTheRequiredWalkEnds(_)
            | EntryOutcome::WalkEnded => return Ok(outcome),
        };
        let proof = proof_of(file, present.length, || {
            self.object
                .work()
                .charge_bytes_within_the_budget(ByteWork::Digested, present.length)?;
            crc32_of_present(&self.object, present.offset, present.length)
        })?;
        Ok(proved_or_named(proof, EntryOutcome::Scanned(present)))
    }

    fn stored(&self, file: &FileHeader) -> EntryOutcome {
        let wanted = file.data.length_stored();
        let present = self
            .object
            .length()
            .saturating_sub(file.data.at)
            .min(wanted);
        let bytes = Stored {
            offset: file.data.at,
            length: present,
        };
        if present < wanted {
            EntryOutcome::CutShort(bytes)
        } else {
            EntryOutcome::Scanned(bytes)
        }
    }

    fn hand_on(&mut self, outcome: EntryOutcome, context: &mut ModuleContext) {
        match outcome {
            EntryOutcome::Scanned(bytes) => self.part(bytes),
            EntryOutcome::CutShort(bytes) => {
                self.not_scanned(NotScanned::Damaged, context);
                self.part(bytes);
            }
            EntryOutcome::Decoded(bytes, found_by) => {
                self.pending.push_back(ModuleOutput::Part(Part {
                    bytes: PartBytes::Kept(bytes),
                    role: PartRole::Child {
                        kind: None,
                        found_by,
                    },
                }));
            }
            EntryOutcome::NothingToScan => {}
            EntryOutcome::NotScanned(reason) => self.not_scanned(reason, context),
            EntryOutcome::Unproved(reason, outcome) => {
                self.not_scanned(reason, context);
                if context.unproved_extra_content() == UnprovedExtraContent::Scanned {
                    self.hand_on(*outcome, context);
                }
            }
            EntryOutcome::SkippedWhereTheRequiredWalkEnds(reason) => {
                if let Some(reason) = reason {
                    self.not_scanned(reason, context);
                }
                if self.walk_past_the_skipped_entry_is_proved(reason, context) {
                    self.walked_beyond_the_reference(context);
                } else {
                    if !self.last_block_proved_whole() {
                        self.not_scanned(NotScanned::Damaged, context);
                    }
                    self.finish();
                }
            }
            EntryOutcome::WalkEnded => self.finish(),
        }
    }

    fn not_scanned(&mut self, reason: NotScanned, context: &mut ModuleContext) {
        self.not_scanned_where_found(reason, self.found_by(), context);
    }

    fn not_scanned_where_found(
        &mut self,
        reason: NotScanned,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) {
        let limit = match reason {
            NotScanned::RefusedByALimit => return,
            NotScanned::Encrypted => {
                if found_by == FoundBy::TheReference {
                    self.pending.push_back(encrypted_fact());
                }
                encrypted_limit(found_by)
            }
            NotScanned::MissingVolume => Limit::MissingVolume,
            NotScanned::UndecodedCompression | NotScanned::LaterFormat => {
                Limit::UndecodedCompression
            }
            NotScanned::Damaged => Limit::DamagedStructure,
            NotScanned::Unproved => Limit::NotBuilt,
            NotScanned::ServiceData(ServiceData::AlternateDataStream) => Limit::AlternateDataStream,
            NotScanned::ServiceData(ServiceData::Other) => Limit::ServiceData,
        };
        context.reached_silently_where_found(found_by, limit);
    }

    fn walk_past_the_skipped_entry_is_proved(
        &self,
        reason: Option<NotScanned>,
        context: &ModuleContext,
    ) -> bool {
        let refused_by_a_size_limit = reason == Some(NotScanned::RefusedByALimit);
        self.last_block_proved_whole()
            && (!refused_by_a_size_limit
                || context.unproved_extra_content() == UnprovedExtraContent::Scanned)
    }

    const fn last_block_proved_whole(&self) -> bool {
        match &self.state {
            State::Walking(walk) => walk.last_block_proved_whole,
            State::Unopened | State::Finished => false,
        }
    }

    fn walked_beyond_the_reference(&mut self, context: &ModuleContext) {
        if let Some(walk) = self.walk_mut() {
            walk.found_by = FoundBy::DebarAlone;
        }
        self.read_beyond_the_reference(context);
    }

    fn read_beyond_the_reference(&mut self, context: &ModuleContext) {
        if let Some(work) = context.work_beyond_the_reference() {
            self.object = self.object.clone().read_again_and_metered_by(work);
        }
    }

    fn ended_if_the_walk_beyond_the_reference_fails(
        &mut self,
        read: Result<(), ModuleError>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if contained_beyond_the_reference(self.found_by(), read, context)?.is_none() {
            self.finish();
        }
        Ok(())
    }

    fn found_by(&self) -> FoundBy {
        match &self.state {
            State::Walking(walk) => walk.found_by,
            State::Unopened | State::Finished => FoundBy::TheReference,
        }
    }

    fn part(&mut self, bytes: Stored) {
        if bytes.length == 0 {
            return;
        }
        self.pending.push_back(ModuleOutput::Part(Part {
            bytes: PartBytes::Window {
                offset: bytes.offset,
                length: bytes.length,
            },
            role: PartRole::Child {
                kind: None,
                found_by: self.found_by(),
            },
        }));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stored {
    offset: u64,
    length: u64,
}

#[must_use]
enum EntryOutcome {
    Scanned(Stored),
    Decoded(Rc<dyn ObjectBytes>, FoundBy),
    CutShort(Stored),
    NothingToScan,
    NotScanned(NotScanned),
    Unproved(NotScanned, Box<EntryOutcome>),
    SkippedWhereTheRequiredWalkEnds(Option<NotScanned>),
    WalkEnded,
}

fn deobscured<'o>(
    archive: &Object<'o>,
    data: &EntryData,
) -> Result<(Object<'o>, EntryData), ModuleError> {
    let length = data.packed_size.min(LARGEST_COMMENT_READ);
    archive.charge_decoded(usize::try_from(length).unwrap_or(usize::MAX))?;
    let packed = bytes_present(archive, data.at, length)?;
    let plain = rar14_headers::deobscured_comment(&packed);
    let packed_size = plain.as_slice().length();
    Ok((
        Object::held(plain, archive.work()),
        EntryData {
            at: 0,
            packed_size,
            ..*data
        },
    ))
}

fn outcome_of_decoded(
    file: &FileHeader,
    decoded: Decoded,
    found_by: FoundBy,
    context: &mut ModuleContext,
) -> Result<EntryOutcome, ModuleError> {
    let whole = !decoded
        .limits
        .iter()
        .any(|limit| matches!(limit, Limit::DamagedStructure | Limit::UndecodedCompression));
    for limit in decoded.limits {
        context.reached_silently_where_found(found_by, limit);
    }
    let Some(bytes) = decoded.bytes else {
        return Ok(EntryOutcome::NothingToScan);
    };
    let outcome = EntryOutcome::Decoded(bytes, found_by);
    Ok(match decoded.digest {
        Some(digest) if whole => {
            proved_or_named(proof_of(file, digest.produced, || Ok(digest.crc))?, outcome)
        }
        Some(_) => proved_or_named(ExtractionProof::FailsItsCheck, outcome),
        None => outcome,
    })
}

fn unproved_by_its_header(outcome: EntryOutcome) -> EntryOutcome {
    match outcome {
        EntryOutcome::Scanned(_) | EntryOutcome::CutShort(_) | EntryOutcome::Decoded(..) => {
            EntryOutcome::Unproved(NotScanned::Damaged, Box::new(outcome))
        }
        EntryOutcome::Unproved(_, scannable) => {
            EntryOutcome::Unproved(NotScanned::Damaged, scannable)
        }
        EntryOutcome::NothingToScan
        | EntryOutcome::NotScanned(_)
        | EntryOutcome::SkippedWhereTheRequiredWalkEnds(_)
        | EntryOutcome::WalkEnded => outcome,
    }
}

const fn encrypted_limit(found_by: FoundBy) -> Limit {
    match found_by {
        FoundBy::TheReference => Limit::Encrypted,
        FoundBy::DebarAlone => Limit::EncryptedExtraContent,
    }
}

fn proved_or_named(proof: ExtractionProof, outcome: EntryOutcome) -> EntryOutcome {
    match proof {
        ExtractionProof::Holds => outcome,
        ExtractionProof::FailsItsCheck => {
            EntryOutcome::Unproved(NotScanned::Damaged, Box::new(outcome))
        }
        ExtractionProof::HasNoCheck => {
            EntryOutcome::Unproved(NotScanned::Unproved, Box::new(outcome))
        }
    }
}

fn names_a_missing_volume_beside(file: &FileHeader, outcome: &EntryOutcome) -> bool {
    let split = file.split_before || file.split_after;
    let not_a_link = match file.entry {
        EntryKind::File | EntryKind::Directory => true,
        EntryKind::Link => false,
    };
    let not_named_otherwise = match outcome {
        EntryOutcome::NotScanned(reason) => *reason != NotScanned::MissingVolume,
        EntryOutcome::WalkEnded => false,
        EntryOutcome::Scanned(_)
        | EntryOutcome::Decoded(..)
        | EntryOutcome::CutShort(_)
        | EntryOutcome::Unproved(..)
        | EntryOutcome::NothingToScan
        | EntryOutcome::SkippedWhereTheRequiredWalkEnds(_) => true,
    };
    split && not_a_link && not_named_otherwise
}

impl EntryOutcome {
    const fn not_scanned_because(&self) -> Option<NotScanned> {
        match self {
            Self::NotScanned(reason) | Self::Unproved(reason, _) => Some(*reason),
            Self::SkippedWhereTheRequiredWalkEnds(reason) => *reason,
            Self::Scanned(_)
            | Self::Decoded(..)
            | Self::CutShort(_)
            | Self::NothingToScan
            | Self::WalkEnded => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotScanned {
    RefusedByALimit,
    Encrypted,
    MissingVolume,
    UndecodedCompression,
    Damaged,
    Unproved,
    LaterFormat,
    ServiceData(ServiceData),
}

const fn encrypted_fact<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Encrypted {
        content: EncryptedContent::Archive,
        decryptable: false,
    })
}

fn kept_in_the_store(
    text: &[u8],
    found_by: FoundBy,
    context: &mut ModuleContext,
) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
    let refused = |limit, context: &mut ModuleContext| {
        match found_by {
            FoundBy::TheReference => context.reached(limit),
            FoundBy::DebarAlone => context.reached_beyond_the_reference(limit),
        }
        Ok(None)
    };
    let produced = match found_by {
        FoundBy::TheReference => context.produce(),
        FoundBy::DebarAlone => context.produce_beyond_the_reference(),
    };
    let mut production = match produced {
        Ok(production) => production,
        Err(StoreError::Refused(limit)) => return refused(limit, context),
        Err(fault) => return Err(fault.into()),
    };
    let written = production.write(text);
    let kept = production.finished();
    match written {
        Ok(()) => Ok(Some(kept)),
        Err(StoreError::Refused(limit)) => refused(limit, context),
        Err(fault) => Err(fault.into()),
    }
}

enum CommentDecoded {
    Whole(Vec<u8>),
    FailingItsCheck(Vec<u8>),
    NotDecoded(Vec<Limit>),
}

fn contained_beyond_the_reference<T>(
    found_by: FoundBy,
    read: Result<T, ModuleError>,
    context: &mut ModuleContext,
) -> Result<Option<T>, ModuleError> {
    match read {
        Ok(read) => Ok(Some(read)),
        Err(ModuleError::Input(InputError::WorkSpent))
            if found_by == FoundBy::DebarAlone && !context.scan_stopped() =>
        {
            context.reached_beyond_the_reference(Limit::AddedScanTime);
            Ok(None)
        }
        Err(ModuleError::Store(StoreError::Refused(limit))) if found_by == FoundBy::DebarAlone => {
            context.reached_beyond_the_reference(limit);
            Ok(None)
        }
        Err(ModuleError::Input(failure))
            if found_by == FoundBy::DebarAlone && failure.ends_only_the_object_read() =>
        {
            context.reached_beyond_the_reference(Limit::ExtraContentFailed);
            Ok(None)
        }
        Err(failure) => Err(failure),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;

    use debar_image::{FoundBy, ObjectKind};
    use debar_matching::{ScanStop, StopReason, WorkMeter};
    use debar_platform::input::InputError;

    use super::Decoders;
    use super::{CommentState, Entries, State, Walk, contained_beyond_the_reference};
    use crate::context::{ContextOfTheObject, ModuleContext, WorkBeyondTheReference};
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::{Limit, Reached, Room};
    use crate::module::ModuleError;
    use crate::object::Object;
    use crate::rar::headers::Format;

    fn context(held: &ProducedBytesHeld) -> ModuleContext<'_> {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce: 0,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: crate::DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::Rar,
                text_normalised_in_pieces_of: None,
            },
            None,
            WorkMeter::unlimited(),
            held,
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
        )
    }

    fn walking(found_by: FoundBy) -> Entries<'static> {
        Entries {
            object: Object::held(Vec::new(), WorkMeter::unlimited()),
            state: State::Walking(Walk {
                format: Format::Rar5,
                at: 0,
                main: None,
                comment: CommentState::StillLooking,
                position: 0,
                broken_while_opening: false,
                last_block_proved_whole: false,
                found_by,
            }),
            pending: VecDeque::new(),
            tested: None,
            awaiting_a_part: false,
            by_the_reference: Decoders::new(FoundBy::TheReference),
            beyond_the_reference: Decoders::new(FoundBy::DebarAlone),
            last_decoded_by: None,
        }
    }

    fn read_past_the_end() -> Result<(), ModuleError> {
        Err(ModuleError::Input(InputError::BeyondTheEnd {
            offset: 8,
            wanted: 4,
            length: 10,
        }))
    }

    fn unreadable() -> Result<(), ModuleError> {
        Err(ModuleError::Input(InputError::Unreadable {
            offset: 0,
            reason: io::Error::other("the fault this test injects"),
        }))
    }

    #[test]
    fn a_read_past_the_object_s_end_on_the_walk_beyond_the_reference_ends_only_that_walk() {
        let held = ProducedBytesHeld::default();
        let mut context = context(&held);
        let mut beyond = walking(FoundBy::DebarAlone);

        let ended =
            beyond.ended_if_the_walk_beyond_the_reference_fails(read_past_the_end(), &mut context);

        assert!(ended.is_ok());
        assert!(matches!(beyond.state, State::Finished));
        assert_eq!(
            context.into_refusals(),
            [Reached::BeyondTheReference(Limit::ExtraContentFailed)]
        );
    }

    #[test]
    fn an_unreadable_file_on_the_walk_beyond_the_reference_fails_the_module() {
        let held = ProducedBytesHeld::default();
        let mut context = context(&held);
        let mut beyond = walking(FoundBy::DebarAlone);

        let ended = beyond.ended_if_the_walk_beyond_the_reference_fails(unreadable(), &mut context);

        assert!(matches!(
            ended,
            Err(ModuleError::Input(InputError::Unreadable { .. }))
        ));
        assert_eq!(context.into_refusals(), Vec::<Reached>::new());
    }

    #[test]
    fn a_read_failing_on_the_reference_walk_fails_the_module() {
        let held = ProducedBytesHeld::default();
        let mut context = context(&held);
        let mut required = walking(FoundBy::TheReference);

        let ended =
            required.ended_if_the_walk_beyond_the_reference_fails(unreadable(), &mut context);

        assert!(matches!(
            ended,
            Err(ModuleError::Input(InputError::Unreadable { .. }))
        ));
        assert_eq!(context.into_refusals(), Vec::<Reached>::new());
    }

    #[test]
    fn each_item_is_contained_by_its_own_provenance() {
        let held = ProducedBytesHeld::default();
        let mut context = context(&held);

        let comment_only_debar_finds =
            contained_beyond_the_reference(FoundBy::DebarAlone, read_past_the_end(), &mut context);
        let spent = contained_beyond_the_reference(
            FoundBy::DebarAlone,
            Err::<(), _>(ModuleError::Input(InputError::WorkSpent)),
            &mut context,
        );
        let comment_the_reference_reads =
            contained_beyond_the_reference(FoundBy::TheReference, unreadable(), &mut context);

        assert!(matches!(comment_only_debar_finds, Ok(None)));
        assert!(matches!(spent, Ok(None)));
        assert!(matches!(
            comment_the_reference_reads,
            Err(ModuleError::Input(InputError::Unreadable { .. }))
        ));
        assert_eq!(
            context.into_refusals(),
            [
                Reached::BeyondTheReference(Limit::ExtraContentFailed),
                Reached::BeyondTheReference(Limit::AddedScanTime)
            ]
        );
    }

    struct ExtraWork(WorkMeter);

    impl WorkBeyondTheReference for ExtraWork {
        fn meter(&self) -> WorkMeter {
            self.0.clone()
        }
    }

    const MARKER_PAST_THE_REFERENCE_S_SEARCH: usize = 2 * 1024 * 1024 - 10;

    fn carrier_with_a_late_rar5_marker(marker_kind: u8) -> Vec<u8> {
        let mut bytes = vec![b'x'; MARKER_PAST_THE_REFERENCE_S_SEARCH];
        bytes.extend_from_slice(b"Rar!\x1a\x07");
        bytes.extend_from_slice(&[marker_kind, 0]);
        bytes.resize(MARKER_PAST_THE_REFERENCE_S_SEARCH + 64, 0);
        bytes
    }

    fn work_of_the_marker_search() -> u64 {
        let held = ProducedBytesHeld::default();
        let mut context = context(&held);
        let meter = WorkMeter::unlimited();
        let not_a_marker = carrier_with_a_late_rar5_marker(9);
        let mut entries = Entries::new(Object::held(not_a_marker, meter.clone()));
        entries.open(&mut context).unwrap();
        meter.spent().saturating_add(1)
    }

    #[test]
    fn a_rar5_marker_past_the_reference_s_search_is_checked_on_the_extra_meter() {
        let held = ProducedBytesHeld::default();
        let extra = ExtraWork(WorkMeter::unlimited());
        let mut context = context(&held).metering_work_beyond_the_reference_by(&extra);
        let required = WorkMeter::allowing(work_of_the_marker_search());
        let mut entries = Entries::new(Object::held(carrier_with_a_late_rar5_marker(1), required));

        let opened = entries.open(&mut context);

        assert!(opened.is_ok(), "{opened:?}");
        assert!(matches!(
            entries.state,
            State::Walking(Walk {
                format: Format::Rar5,
                found_by: FoundBy::DebarAlone,
                ..
            })
        ));
    }

    #[test]
    fn a_shutdown_seen_on_the_walk_beyond_the_reference_fails_the_module() {
        let held = ProducedBytesHeld::default();
        let stop = ScanStop::new();
        stop.request(StopReason::ShuttingDown);
        let extra = ExtraWork(WorkMeter::stopped_by(None, Some(stop)));
        let mut context = context(&held).metering_work_beyond_the_reference_by(&extra);

        let stopped = contained_beyond_the_reference(
            FoundBy::DebarAlone,
            Err::<(), _>(ModuleError::Input(InputError::WorkSpent)),
            &mut context,
        );

        assert!(matches!(
            stopped,
            Err(ModuleError::Input(InputError::WorkSpent))
        ));
        assert_eq!(context.into_refusals(), Vec::<Reached>::new());
    }
}
