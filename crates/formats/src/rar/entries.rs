use std::collections::VecDeque;

use debar_platform::input::ObjectBytes;

use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact, Unsupported};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::rar::headers::{
    Block, BlockKind, CommentData, Content, EntryKind, FileHeader, Format, MainHeader,
    OldStyleComment, Read,
};
use crate::rar::marker::{Opening, opening};
use crate::rar::names::{rar4_comment, rar5_comment};
use crate::rar::{rar4_headers, rar5_headers};

const LONGEST_COMMENT_TEXT: u64 = 65_535;

pub struct Entries<'o> {
    object: Object<'o>,
    state: State,
    pending: VecDeque<ModuleOutput<'o>>,
    tested: Option<FileHeader>,
    awaiting_a_part: bool,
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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentState {
    StillLooking,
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
        }
        loop {
            if let Some(output) = self.pending.pop_front() {
                self.awaiting_a_part = matches!(output, ModuleOutput::Part(_));
                return Ok(Some(output));
            }
            if let Some(file) = self.tested.take() {
                self.after_the_test(&file, context);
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
                });
            }
            Opening::Rar14 => self.not_scanned(NotScanned::UndecodedCompression, context),
            Opening::LaterFormat => self.not_scanned(NotScanned::LaterFormat, context),
            Opening::NotFound => self.not_scanned(NotScanned::Damaged, context),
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
        } = match read {
            Read::Block(block) => block,
            Read::EndOfFile => {
                self.finish();
                return Ok(());
            }
            Read::Refused => {
                self.not_scanned(NotScanned::Damaged, context);
                self.finish();
                return Ok(());
            }
        };
        if cut_short {
            self.not_scanned(NotScanned::Damaged, context);
        }
        if let Some(walking) = self.walk_mut() {
            walking.at = next_at;
        }
        match kind {
            BlockKind::Main(main) => self.main_header(main, walk.format, context)?,
            BlockKind::HeadersEncrypted => {
                self.not_scanned(NotScanned::Encrypted, context);
                self.finish();
            }
            BlockKind::End => self.finish(),
            BlockKind::Other => {}
            BlockKind::Comment(comment) => {
                if walk.main.is_some() && walk.comment == CommentState::StillLooking {
                    self.settle_the_comment();
                    self.comment(walk.format, &comment, context)?;
                }
            }
            BlockKind::File(file) => {
                if walk.main.is_some() {
                    self.file_header(file);
                }
            }
        }
        Ok(())
    }

    fn settle_the_comment(&mut self) {
        if let Some(walk) = self.walk_mut() {
            walk.comment = CommentState::Settled;
        }
    }

    fn main_header(
        &mut self,
        main: MainHeader,
        format: Format,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if main.headers_encrypted {
            self.not_scanned(NotScanned::Encrypted, context);
            self.finish();
            return Ok(());
        }
        let first = self.walk_mut().is_some_and(|walk| walk.main.is_none());
        if let Some(walk) = self.walk_mut() {
            walk.main = Some(main);
        }
        match main.old_style_comment {
            Some(old) if first => {
                self.settle_the_comment();
                match old {
                    OldStyleComment::Readable(comment) => {
                        self.comment(format, &comment, context)?;
                    }
                    OldStyleComment::Refused => {
                        self.not_scanned(NotScanned::Damaged, context);
                    }
                }
            }
            Some(_) | None => {}
        }
        Ok(())
    }

    fn file_header(&mut self, file: FileHeader) {
        self.settle_the_comment();
        let Some(walk) = self.walk_mut() else {
            return;
        };
        walk.position = walk.position.saturating_add(1);
        let position = walk.position;
        self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
            name: Some(file.name.clone()),
            compressed_size: file.data.packed_size,
            real_size: file.data.size_passed(),
            encrypted: file.encrypted,
            position,
        }));
        self.tested = Some(file);
    }

    fn comment(
        &mut self,
        format: Format,
        comment: &CommentData,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if comment.encrypted {
            self.not_scanned(NotScanned::Encrypted, context);
            return Ok(());
        }
        match comment.data.content {
            Content::Stored => {}
            Content::Compressed(_) | Content::Refused => {
                self.not_scanned(NotScanned::UndecodedCompression, context);
                return Ok(());
            }
        }
        let wanted = comment.data.length_stored().min(LONGEST_COMMENT_TEXT);
        let present = self
            .object
            .length()
            .saturating_sub(comment.data.at)
            .min(wanted);
        let mut stored = vec![0u8; usize::try_from(present).unwrap_or(0)];
        self.object.read_at(comment.data.at, &mut stored)?;
        let mut text = match format {
            Format::Rar4 => rar4_comment(&stored),
            Format::Rar5 => rar5_comment(&stored),
        };
        text.push(0);
        self.pending.push_back(ModuleOutput::Part(Part {
            bytes: PartBytes::Produced(text),
            role: PartRole::Child { kind: None },
        }));
        Ok(())
    }

    fn after_the_test(&mut self, file: &FileHeader, context: &mut ModuleContext) {
        let outcome = self.outcome_of(file, context);
        self.hand_on(outcome, context);
    }

    fn outcome_of(&self, file: &FileHeader, context: &mut ModuleContext) -> EntryOutcome {
        if context.admit(0).is_err() {
            return EntryOutcome::WalkEnded(None);
        }
        if file.entry == EntryKind::Directory {
            return EntryOutcome::NothingToScan;
        }
        let in_a_volume = match &self.state {
            State::Walking(walk) => walk.main.is_some_and(|main| main.volume),
            State::Unopened | State::Finished => false,
        };
        let skipped = |reason| {
            if in_a_volume && file.split_after {
                EntryOutcome::WalkEnded(Some(NotScanned::MissingVolume))
            } else {
                EntryOutcome::NotScanned(reason)
            }
        };
        if context.admit(file.data.size_passed()).is_err() {
            return skipped(NotScanned::RefusedByALimit);
        }
        if file.encrypted {
            return match skipped(NotScanned::Encrypted) {
                EntryOutcome::WalkEnded(_) => EntryOutcome::EncryptedAndWalkEnded,
                other => other,
            };
        }
        if file.entry == EntryKind::Link {
            return EntryOutcome::NothingToScan;
        }
        if file.split_before || file.split_after {
            return EntryOutcome::NotScanned(NotScanned::MissingVolume);
        }
        match file.data.content {
            Content::Stored => self.stored(file),
            Content::Compressed(_) | Content::Refused => {
                EntryOutcome::NotScanned(NotScanned::UndecodedCompression)
            }
        }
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
            NotScanned::Encrypted => self.pending.push_back(encrypted_fact()),
            NotScanned::MissingVolume => context.reached_silently(Limit::MissingVolume),
            NotScanned::UndecodedCompression => {
                context.reached_silently(Limit::UndecodedCompression);
            }
            NotScanned::Damaged => context.reached_silently(Limit::DamagedStructure),
            NotScanned::LaterFormat => self
                .pending
                .push_back(ModuleOutput::Fact(Fact::Unsupported(Unsupported::Variant))),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryOutcome {
    Scanned(Stored),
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
}

const fn encrypted_fact<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Encrypted {
        content: EncryptedContent::Archive,
        decryptable: false,
    })
}
