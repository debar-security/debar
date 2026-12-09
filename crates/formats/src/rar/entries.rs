use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::ObjectBytes;

use crate::byte_store::StoreError;
use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::rar::comment_text::{RegeneratedCommentText, comment_text, conversion_of};
use crate::rar::headers::{
    Block, BlockKind, CommentCheck, CommentData, Content, Decoder, EntryKind, FileHeader, Format,
    LARGEST_COMMENT_READ, MainHeader, OldStyleComment, Rar5Compression, Read, Refusal, ServiceData,
};
use crate::rar::marker::{Opening, opening};
use crate::rar::present::crc32_of_present;
use crate::rar::rar5_files::ArchiveDecoder;
use crate::rar::{rar4_headers, rar5_headers};

pub struct Entries<'o> {
    object: Object<'o>,
    state: State,
    pending: VecDeque<ModuleOutput<'o>>,
    tested: Option<FileHeader>,
    awaiting_a_part: bool,
    rar5: ArchiveDecoder,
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
            rar5: ArchiveDecoder::new(),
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
                self.after_the_test(&file, context)?;
                continue;
            }
            match self.state {
                State::Finished => return Ok(None),
                State::Unopened => self.open(context)?,
                State::Walking(walk) => self.next_block(walk, context)?,
            }
        }
    }
}

impl Entries<'_> {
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
        match opening(&self.object)? {
            Opening::Archive { format, blocks_at } => {
                self.state = State::Walking(Walk {
                    format,
                    at: blocks_at,
                    main: None,
                    comment: CommentState::StillLooking,
                    position: 0,
                    broken_while_opening: false,
                });
            }
            Opening::Rar14 => self.not_scanned(NotScanned::UndecodedCompression, context),
            Opening::LaterFormat => self.not_scanned(NotScanned::LaterFormat, context),
            Opening::CutShort | Opening::NotFound | Opening::MarkerStartsPastTheLastOpened => {
                self.not_scanned(NotScanned::Damaged, context);
            }
        }
        Ok(())
    }

    fn next_block(&mut self, walk: Walk, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let read = match walk.format {
            Format::Rar4 => rar4_headers::block_at(&self.object, walk.at)?,
            Format::Rar5 => rar5_headers::block_at(&self.object, walk.at)?,
        };
        let Block {
            kind,
            next_at,
            cut_short,
            fields_missing,
            crc_holds,
        } = match read {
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
                self.settle_the_comment(context)?;
                self.not_scanned(NotScanned::Damaged, context);
                self.finish();
                return Ok(());
            }
        };
        let data_past_the_end = next_at > self.object.length();
        let size_taken_as_nothing = match &kind {
            BlockKind::File(file) => file.data.has_a_size_taken_as_nothing(),
            BlockKind::Comment(comment) => comment.data.has_a_size_taken_as_nothing(),
            BlockKind::Main(_)
            | BlockKind::HeadersEncrypted
            | BlockKind::End
            | BlockKind::Other
            | BlockKind::ServiceData(_) => false,
        };
        if cut_short || fields_missing || !crc_holds || data_past_the_end || size_taken_as_nothing {
            self.not_scanned(NotScanned::Damaged, context);
        }
        let opening = walk.position == 0;
        if let Some(walking) = self.walk_mut() {
            walking.at = next_at;
            walking.broken_while_opening |= opening && !crc_holds;
        }
        match kind {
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
        let position = walk.position;
        self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
            name: Some(file.name.clone()),
            compressed_size: file.data.packed_size,
            real_size: file.data.size_passed(),
            encrypted: file.encrypted(),
            position,
        }));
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
        let (text, regenerable) = match comment.data.content {
            Content::Stored => {
                if broken_while_opening
                    || comment.refused_by_its_header
                    || !self.check_holds(comment)?
                {
                    self.not_scanned(NotScanned::Damaged, context);
                    return Ok(());
                }
                let stored_length = self
                    .object
                    .length()
                    .saturating_sub(comment.data.at)
                    .min(comment.data.length_stored().min(LARGEST_COMMENT_READ));
                let Some(stored) = self.object.window(comment.data.at, stored_length) else {
                    return Ok(());
                };
                let conversion = conversion_of(format, &stored)?;
                (
                    comment_text(conversion, &stored)?,
                    Some((stored, conversion)),
                )
            }
            Content::Compressed(Decoder::Rar50(window)) => {
                if broken_while_opening || comment.refused_by_its_header {
                    self.not_scanned(NotScanned::Damaged, context);
                    return Ok(());
                }
                match self.decoded_comment_text(comment, window, context)? {
                    Ok(text) => (text, None),
                    Err(limits) => {
                        for limit in limits {
                            context.reached_silently(limit);
                        }
                        return Ok(());
                    }
                }
            }
            Content::Compressed(_) | Content::Refused => {
                self.not_scanned(NotScanned::UndecodedCompression, context);
                return Ok(());
            }
        };
        let length = u64::try_from(text.len()).unwrap_or(u64::MAX);
        let bytes = match regenerable {
            _ if length <= context.room_to_produce_a_part() => PartBytes::Produced(text),
            Some((stored, conversion)) => PartBytes::Regenerable(Box::new(
                RegeneratedCommentText::new(stored, conversion, length),
            )),
            None => match kept_in_the_store(&text, context)? {
                Some(kept) => PartBytes::Kept(kept),
                None => return Ok(()),
            },
        };
        self.pending.push_back(ModuleOutput::Part(Part {
            bytes,
            role: PartRole::Child { kind: None },
        }));
        Ok(())
    }

    fn decoded_comment_text(
        &self,
        comment: &CommentData,
        window: Rar5Compression,
        context: &mut ModuleContext,
    ) -> Result<Result<Vec<u8>, Vec<Limit>>, ModuleError> {
        let alone = Rar5Compression {
            solid: false,
            ..window
        };
        let checked = !matches!(comment.check, CommentCheck::Unchecked);
        let decoded = ArchiveDecoder::new().decoded_comment(
            &self.object,
            &comment.data,
            alone,
            checked,
            context,
        )?;
        if decoded.limits.contains(&Limit::LargestDecoderHistory) {
            return Ok(Err(vec![Limit::LargestDecoderHistory]));
        }
        let holds = match (comment.check, decoded.crc) {
            (CommentCheck::Unchecked, _) => true,
            (CommentCheck::Crc32(expected), Some(crc)) => crc == expected,
            (CommentCheck::LowCrc16(expected), Some(crc)) => crc & 0xffff == u32::from(expected),
            (CommentCheck::Crc32(_) | CommentCheck::LowCrc16(_), None) => false,
        };
        match decoded.text {
            Some(text) if holds => {
                for limit in decoded.limits {
                    context.reached_silently(limit);
                }
                Ok(Ok(text))
            }
            Some(_) | None => Ok(Err(vec![Limit::DamagedStructure])),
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
        self.hand_on(outcome, context);
        Ok(())
    }

    fn outcome_of(
        &mut self,
        file: &FileHeader,
        context: &mut ModuleContext,
    ) -> Result<EntryOutcome, ModuleError> {
        if context.admit(0).is_err() {
            return Ok(EntryOutcome::WalkEnded(None));
        }
        let in_a_volume = match &self.state {
            State::Walking(walk) => walk.main.is_some_and(|main| main.volume),
            State::Unopened | State::Finished => false,
        };
        let walk_ends_or = |outcome| {
            if in_a_volume && file.split_after {
                EntryOutcome::WalkEnded(Some(NotScanned::MissingVolume))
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
            return Ok(walk_ends_or(EntryOutcome::NotScanned(
                NotScanned::RefusedByALimit,
            )));
        }
        if file.encrypted() {
            return Ok(
                match walk_ends_or(EntryOutcome::NotScanned(NotScanned::Encrypted)) {
                    EntryOutcome::WalkEnded(_) => EntryOutcome::EncryptedAndWalkEnded,
                    other => other,
                },
            );
        }
        if file.entry == EntryKind::Link {
            return Ok(EntryOutcome::NothingToScan);
        }
        if file.split_before || file.split_after {
            return Ok(EntryOutcome::NotScanned(NotScanned::MissingVolume));
        }
        Ok(match file.data.content {
            Content::Stored => self.stored(file),
            Content::Compressed(Decoder::Rar50(window)) => {
                let decoded = self.rar5.decoded(
                    &self.object,
                    &file.data,
                    window,
                    context.room_to_decode(),
                    context,
                )?;
                for limit in decoded.limits {
                    context.reached_silently(limit);
                }
                if let Some(limit) = decoded.refused_by_the_store {
                    context.reached(limit);
                }
                decoded
                    .bytes
                    .map_or(EntryOutcome::NothingToScan, EntryOutcome::Decoded)
            }
            Content::Compressed(_) | Content::Refused => {
                EntryOutcome::NotScanned(NotScanned::UndecodedCompression)
            }
        })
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
            EntryOutcome::Decoded(bytes) => self.pending.push_back(ModuleOutput::Part(Part {
                bytes: PartBytes::Kept(bytes),
                role: PartRole::Child { kind: None },
            })),
            EntryOutcome::NothingToScan => {}
            EntryOutcome::NotScanned(reason) => self.not_scanned(reason, context),
            EntryOutcome::EncryptedAndWalkEnded => {
                self.not_scanned(NotScanned::Encrypted, context);
                self.not_scanned(NotScanned::MissingVolume, context);
                self.finish();
            }
            EntryOutcome::WalkEnded(reason) => {
                if let Some(reason) = reason {
                    self.not_scanned(reason, context);
                }
                self.finish();
            }
        }
    }

    fn not_scanned(&mut self, reason: NotScanned, context: &mut ModuleContext) {
        match reason {
            NotScanned::RefusedByALimit => {}
            NotScanned::Encrypted => {
                context.reached_silently(Limit::Encrypted);
                self.pending.push_back(encrypted_fact());
            }
            NotScanned::MissingVolume => context.reached_silently(Limit::MissingVolume),
            NotScanned::UndecodedCompression | NotScanned::LaterFormat => {
                context.reached_silently(Limit::UndecodedCompression);
            }
            NotScanned::Damaged => context.reached_silently(Limit::DamagedStructure),
            NotScanned::ServiceData(ServiceData::AlternateDataStream) => {
                context.reached_silently(Limit::AlternateDataStream);
            }
            NotScanned::ServiceData(ServiceData::Other) => {
                context.reached_silently(Limit::ServiceData);
            }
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
            role: PartRole::Child { kind: None },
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
    Decoded(Rc<dyn ObjectBytes>),
    CutShort(Stored),
    NothingToScan,
    NotScanned(NotScanned),
    EncryptedAndWalkEnded,
    WalkEnded(Option<NotScanned>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotScanned {
    RefusedByALimit,
    Encrypted,
    MissingVolume,
    UndecodedCompression,
    Damaged,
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
    context: &mut ModuleContext,
) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
    let refused = |limit, context: &mut ModuleContext| {
        context.reached(limit);
        Ok(None)
    };
    let mut production = match context.produce() {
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
