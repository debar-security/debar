use debar_image::FoundBy;
use std::collections::VecDeque;
use std::rc::Rc;

use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::byte_store::StoreError;
use crate::context::{ModuleContext, PartOutcome, UnprovedExtraContent};
use crate::facts::{EncryptedContent, Fact};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::rar::blocks::block_at;
use crate::rar::comment_text::{ContentExtent, comment_text, utf8_of_utf16};
use crate::rar::content_check::{ListedCheck, holds_for_the_bytes_present};
use crate::rar::entry_production::{
    CommentWanted, Decoded, Reading, Wanted, WholeComment, WholeCommentBeingKept,
    larger_than_the_room,
};
use crate::rar::extraction_proof::{ExtractionProof, proof_is_wanted, proof_of};
use crate::rar::headers::{
    BlockKind, CommentCharacters, CommentData, CommentInAHeader, Content, Decoder, EntryData,
    EntryKind, FileHeader, Format, HeaderCheck, LARGEST_COMMENT_READ, MainHeader, Obscured,
    OldStyleComment, Rar4Compression, Rar4Method, Rar5Compression, Read, Refusal, ServiceData,
};
use crate::rar::marker::{Opening, Search, archive_opening, search};
use crate::rar::present::bytes_present;
use crate::rar::rar3_files::{CommentKept, Rar3ArchiveDecoder};
use crate::rar::rar5_files::ArchiveDecoder;
use crate::rar::rar14_headers;

pub struct Entries<'o> {
    object: Object<'o>,
    state: State,
    pending: VecDeque<ModuleOutput<'o>>,
    beside_the_walk: VecDeque<ModuleOutput<'o>>,
    tested: Option<Tested>,
    awaiting_a_part: bool,
    by_the_reference: Decoders,
    beyond_the_reference: Decoders,
    last_decoded_by: Option<FoundBy>,
}

struct Tested {
    file: FileHeader,
    owed: ContentOwed,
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
    main: Option<ArchiveOpened>,
    comment: CommentState,
    position: u64,
    headers_while_opening: HeadersWhileOpening,
    a_stream_began_here: bool,
    last_block_proved_whole: bool,
    latest_stated_check: Option<u32>,
    found_by: FoundBy,
}

#[derive(Clone, Copy)]
struct ArchiveOpened {
    volume: bool,
    solid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadersWhileOpening {
    Whole,
    WholeButOneHoldsAComment,
    Broken,
}

impl HeadersWhileOpening {
    const fn with(self, check: HeaderCheck) -> Self {
        match (self, check) {
            (Self::Broken, _) | (_, HeaderCheck::Fails) => Self::Broken,
            (Self::WholeButOneHoldsAComment, _) | (_, HeaderCheck::HoldsUpToTheCommentInIt) => {
                Self::WholeButOneHoldsAComment
            }
            (Self::Whole, HeaderCheck::Holds) => Self::Whole,
        }
    }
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
            beside_the_walk: VecDeque::new(),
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
                self.awaiting_a_part = output.hands_a_part_on();
                return Ok(Some(output));
            }
            if let Some(output) = self.beside_the_walk.pop_front() {
                return Ok(Some(output));
            }
            if let Some(tested) = self.tested.take() {
                let read = self.after_the_test(tested, context);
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
                let opened = archive_opening(&self.object, marker).map_err(ModuleError::Input);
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
                    headers_while_opening: HeadersWhileOpening::Whole,
                    a_stream_began_here: false,
                    last_block_proved_whole: false,
                    latest_stated_check: None,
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
        let block = match block_at(walk.format, &self.object, walk.at, walk.main.is_none())? {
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
                if walk.position == 0
                    && refusal == Refusal::Broken
                    && let Some(walking) = self.walk_mut()
                {
                    walking.headers_while_opening = HeadersWhileOpening::Broken;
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
            if opening {
                walking.headers_while_opening = walk.headers_while_opening.with(block.check);
            }
            walking.last_block_proved_whole = proved_whole;
        }
        match block.kind {
            BlockKind::Main(main) => self.main_header(main, context)?,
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
            BlockKind::HeaderCopies | BlockKind::RecoveryData(_) | BlockKind::Other => {}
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
                    self.comment_the_reference_passes_over(&comment, context)?;
                }
            },
            BlockKind::ServiceData(service) => {
                self.not_scanned(NotScanned::ServiceData(service), context);
            }
            BlockKind::File(file) => {
                self.settle_the_comment(context)?;
                if let Some(CommentInAHeader::Readable { comment, .. }) =
                    file.comment_in_its_header.as_deref()
                    && context.accounts().is_some()
                {
                    self.comment_the_reference_passes_over(comment, context)?;
                }
                self.file_header(file, context.content_owed());
            }
        }
        Ok(())
    }

    fn settle_the_comment(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let Some(walk) = self.walk_mut() else {
            return Ok(());
        };
        let held = std::mem::replace(&mut walk.comment, CommentState::Settled);
        let headers = walk.headers_while_opening;
        let CommentState::Held(comment) = held else {
            return Ok(());
        };
        if headers == HeadersWhileOpening::WholeButOneHoldsAComment && context.accounts().is_some()
        {
            return self.comment_the_reference_passes_over(&comment, context);
        }
        self.comment(&comment, headers != HeadersWhileOpening::Whole, context)
    }

    fn main_header(
        &mut self,
        main: MainHeader,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if main.headers_encrypted {
            self.not_scanned(NotScanned::Encrypted, context);
            self.finish();
            return Ok(());
        }
        let first = self.walk_mut().is_some_and(|walk| walk.main.is_none());
        if let Some(walk) = self.walk_mut() {
            walk.main = Some(ArchiveOpened {
                volume: main.volume,
                solid: main.solid,
            });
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
                self.comment_the_reference_passes_over(&comment, context)?;
            }
            Some(OldStyleComment::Refused) => self.not_scanned(NotScanned::Damaged, context),
            None => {}
        }
        Ok(())
    }

    fn file_header(&mut self, file: FileHeader, owed: ContentOwed) {
        let Some(walk) = self.walk_mut() else {
            return;
        };
        walk.position = walk.position.saturating_add(1);
        walk.a_stream_began_here |=
            begins_a_stream(&file, walk.main.is_some_and(|main| main.solid));
        walk.latest_stated_check = file
            .listed_check
            .map(ListedCheck::first_word)
            .or(walk.latest_stated_check);
        let (position, found_by) = (walk.position, walk.found_by);
        let stated_check = walk.latest_stated_check;
        if found_by == FoundBy::TheReference {
            self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
                name: Some(file.name.clone()),
                compressed_size: file.data.packed_size,
                real_size: file.data.size_passed(),
                encrypted: file.encrypted(),
                position,
                stated_check,
            }));
        }
        self.tested = Some(Tested { file, owed });
    }

    fn comment(
        &mut self,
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
        let owed = context.content_owed();
        let Some(read) =
            self.comment_read(comment, broken_while_opening, self.found_by(), context)?
        else {
            return Ok(());
        };
        let Some(kept) = kept_in_the_store(&read.text, read.found_by, context)? else {
            return Ok(());
        };
        let text_alone =
            |from, ended| child_found_by(read.found_by, PartBytes::Decoded { kept, from, ended });
        if read.extent.is_all_in(&read.text) || context.accounts().is_none() {
            let from = read_from(window_read(comment, read.reading), context);
            let part = text_alone(from, end_of(read.reading));
            self.pending.push_back(owed.handed_on_as(part));
            return Ok(());
        }
        let part = text_alone(
            ReadFrom::BytesOtherPartsHold,
            DecodingEnd::WhereTheFormatEndsIt,
        );
        self.pending.push_back(ModuleOutput::Part(part));
        self.whole_comment(comment, read.whole, read.reading, owed, context)
    }

    fn comment_the_reference_passes_over(
        &mut self,
        comment: &CommentData,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if comment.data.packed_size == 0 {
            return Ok(());
        }
        if context.accounts().is_none() {
            self.not_scanned(NotScanned::ServiceData(ServiceData::Other), context);
            return Ok(());
        }
        if comment.encrypted {
            self.not_scanned_where_found(NotScanned::Encrypted, FoundBy::DebarAlone, context);
            return Ok(());
        }
        let owed = context.content_owed();
        match self.comment_read(comment, false, FoundBy::DebarAlone, context)? {
            Some(read) => self.whole_comment(comment, read.whole, read.reading, owed, context),
            None => Ok(()),
        }
    }

    fn whole_comment(
        &mut self,
        comment: &CommentData,
        whole: WholeCommentRead<'o>,
        reading: Reading,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let read = window_read(comment, reading);
        let (bytes, stored) = match whole {
            WholeCommentRead::Stored(stored) => (
                PartBytes::Window {
                    offset: read.offset,
                    length: read.length,
                },
                stored,
            ),
            WholeCommentRead::Decoded(WholeComment::NotWanted) => return Ok(()),
            WholeCommentRead::Decoded(WholeComment::Refused(limit)) => {
                context
                    .left_out_where_found(FoundBy::DebarAlone, limit)
                    .settles(owed);
                return Ok(());
            }
            WholeCommentRead::Decoded(WholeComment::Kept(kept)) => (
                PartBytes::Decoded {
                    kept: Rc::clone(&kept),
                    from: read_from(read, context),
                    ended: end_of(reading),
                },
                Object::kept(kept, self.object.work()),
            ),
        };
        if bytes.length() == 0 {
            holds_no_bytes(owed);
            return Ok(());
        }
        self.beside_the_walk
            .push_back(owed.handed_on_as(child_found_by(FoundBy::DebarAlone, bytes)));
        match comment.characters {
            CommentCharacters::Bytes | CommentCharacters::Utf8 => Ok(()),
            CommentCharacters::Utf16LittleEndian => self.utf_16_comment_as_text(&stored, context),
        }
    }

    fn utf_16_comment_as_text(
        &mut self,
        stored: &Object<'_>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let owed = context.content_owed();
        let mut text = WholeCommentBeingKept::started(context)?;
        let stored = match context.work_beyond_the_reference() {
            Some(work) => stored.clone().read_again_and_metered_by(work),
            None => stored.clone(),
        };
        let converted = utf8_of_utf16(&stored, &mut |piece| text.take(piece));
        if contained_beyond_the_reference(FoundBy::DebarAlone, converted, context)?.is_none() {
            return Ok(());
        }
        match text.finished() {
            WholeComment::NotWanted => {}
            WholeComment::Refused(limit) => {
                context
                    .left_out_where_found(FoundBy::DebarAlone, limit)
                    .settles(owed);
            }
            WholeComment::Kept(kept) => {
                let part = child_found_by(
                    FoundBy::DebarAlone,
                    PartBytes::Decoded {
                        kept,
                        from: ReadFrom::BytesOtherPartsHold,
                        ended: DecodingEnd::WhereTheFormatEndsIt,
                    },
                );
                self.beside_the_walk.push_back(owed.handed_on_as(part));
            }
        }
        Ok(())
    }

    fn comment_read(
        &mut self,
        comment: &CommentData,
        broken_while_opening: bool,
        walked_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Option<CommentRead<'o>>, ModuleError> {
        let work = match (walked_by, context.work_beyond_the_reference()) {
            (FoundBy::DebarAlone, Some(work)) => work,
            (FoundBy::DebarAlone, None) | (FoundBy::TheReference, _) => self.object.work(),
        };
        let charged = work
            .charge_setup_within_the_budget(SetupWork::RarComment)
            .map_err(ModuleError::Input);
        if contained_beyond_the_reference(walked_by, charged, context)?.is_none() {
            return Ok(None);
        }
        match comment.data.content {
            Content::Stored => {
                self.stored_comment_read(comment, broken_while_opening, walked_by, context)
            }
            Content::Compressed(compressed_by @ (Decoder::Rar4(_) | Decoder::Rar5(_)))
            | Content::Refused(compressed_by @ (Decoder::Rar4(_) | Decoder::Rar5(_))) => self
                .compressed_comment_read(
                    comment,
                    compressed_by,
                    broken_while_opening,
                    walked_by,
                    context,
                ),
            Content::Compressed(Decoder::NothingDecoded)
            | Content::Refused(Decoder::NothingDecoded) => {
                if broken_while_opening || comment.refused_by_its_header {
                    self.not_scanned_where_found(NotScanned::Damaged, walked_by, context);
                }
                self.not_scanned_where_found(NotScanned::UndecodedCompression, walked_by, context);
                Ok(None)
            }
        }
    }

    fn stored_comment_read(
        &mut self,
        comment: &CommentData,
        broken_while_opening: bool,
        walked_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Option<CommentRead<'o>>, ModuleError> {
        let Some(found_by) =
            self.stored_comment_found_by(comment, broken_while_opening, walked_by, context)?
        else {
            return Ok(None);
        };
        let Some(stored) = self.stored_comment(comment, found_by, context) else {
            return Ok(None);
        };
        let text = comment_text(comment.characters, &stored, &stored.work())
            .and_then(|text| Ok((text, extent_of_a_stored_comment(&stored, context)?)));
        let Some((text, extent)) =
            contained_beyond_the_reference(found_by, text.map_err(ModuleError::Input), context)?
        else {
            return Ok(None);
        };
        Ok(Some(CommentRead {
            text,
            found_by,
            extent,
            reading: Reading {
                packed_bytes: stored.length(),
                more_than_declared: false,
            },
            whole: WholeCommentRead::Stored(stored),
        }))
    }

    fn compressed_comment_read(
        &mut self,
        comment: &CommentData,
        compressed_by: Decoder,
        broken_while_opening: bool,
        walked_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Option<CommentRead<'o>>, ModuleError> {
        let Some(found_by) = self.compressed_comment_found_by(
            comment,
            compressed_by,
            broken_while_opening,
            walked_by,
            context,
        ) else {
            return Ok(None);
        };
        let decoded = self.decoded_comment_text(comment, compressed_by, found_by, context);
        let read = match contained_beyond_the_reference(found_by, decoded, context)? {
            Some(CommentDecoded::Whole(text, extent, reading, whole)) => CommentRead {
                text,
                found_by,
                extent,
                reading,
                whole: WholeCommentRead::Decoded(whole),
            },
            Some(CommentDecoded::FailingItsCheck(text, extent, reading, whole)) => {
                self.not_scanned_where_found(NotScanned::Damaged, walked_by, context);
                if !failing_its_check_is_scanned(comment, context) {
                    whole.is_left_out_whatever_room_it_has(context);
                    return Ok(None);
                }
                CommentRead {
                    text,
                    found_by: FoundBy::DebarAlone,
                    extent,
                    reading,
                    whole: WholeCommentRead::Decoded(whole),
                }
            }
            Some(CommentDecoded::NotDecoded(limits)) => {
                for limit in limits {
                    context.reached_silently_where_found(found_by, limit);
                }
                return Ok(None);
            }
            None => return Ok(None),
        };
        Ok(Some(read))
    }

    fn compressed_comment_found_by(
        &mut self,
        comment: &CommentData,
        compressed_by: Decoder,
        broken_while_opening: bool,
        walked_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Option<FoundBy> {
        let unproved = if broken_while_opening || comment.refused_by_its_header {
            NotScanned::Damaged
        } else if compressed_by.decoded_by() == FoundBy::DebarAlone {
            NotScanned::Unproved
        } else {
            return Some(walked_by);
        };
        self.not_scanned_where_found(unproved, walked_by, context);
        (context.unproved_extra_content() != UnprovedExtraContent::LeftOut)
            .then_some(FoundBy::DebarAlone)
    }

    fn stored_comment_found_by(
        &mut self,
        comment: &CommentData,
        broken_while_opening: bool,
        walked_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Option<FoundBy>, ModuleError> {
        if broken_while_opening || comment.refused_by_its_header {
            self.not_scanned_where_found(NotScanned::Damaged, walked_by, context);
            return Ok(
                (context.unproved_extra_content() != UnprovedExtraContent::LeftOut)
                    .then_some(FoundBy::DebarAlone),
            );
        }
        if !self.check_holds(comment)? {
            self.not_scanned_where_found(NotScanned::Damaged, walked_by, context);
            return Ok(
                failing_its_check_is_scanned(comment, context).then_some(FoundBy::DebarAlone)
            );
        }
        if self.object.length().saturating_sub(comment.data.at) < comment.data.length_stored() {
            self.not_scanned_where_found(NotScanned::Damaged, walked_by, context);
        }
        Ok(Some(walked_by))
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
        let wanted = CommentWanted {
            characters: comment.characters,
            listed_check: comment.check,
        };
        let decoded = match compressed_by {
            Decoder::Rar4(compression) => Rar3ArchiveDecoder::new().decoded_comment(
                &archive,
                &data,
                Rar4Compression {
                    solid: false,
                    ..compression
                },
                if matches!(comment.check, Some(ListedCheck::LowCrc16(_)))
                    || comment.obscured == Obscured::ByTheCommentKey
                {
                    CommentKept::LastWrite
                } else {
                    CommentKept::EveryWrite
                },
                wanted,
                context,
            )?,
            Decoder::Rar5(window) => ArchiveDecoder::new(found_by).decoded_comment(
                &archive,
                &comment.data,
                Rar5Compression {
                    solid: false,
                    ..window
                },
                wanted,
                context,
            )?,
            Decoder::NothingDecoded => {
                return Ok(CommentDecoded::NotDecoded(vec![
                    Limit::UndecodedCompression,
                ]));
            }
        };
        if decoded.limits.contains(&Limit::UndecodedCompression) {
            decoded.whole.is_left_out_whatever_room_it_has(context);
            return Ok(CommentDecoded::NotDecoded(vec![
                Limit::UndecodedCompression,
            ]));
        }
        if decoded.limits.contains(&Limit::LargestDecoderHistory) {
            return Ok(CommentDecoded::NotDecoded(vec![
                Limit::LargestDecoderHistory,
            ]));
        }
        match decoded.text {
            Some(text) if decoded.check_holds && !decoded.dropped_by_the_reference => {
                for limit in decoded.limits {
                    context.reached_silently_where_found(found_by, limit);
                }
                Ok(CommentDecoded::Whole(
                    text,
                    decoded.extent,
                    decoded.read,
                    decoded.whole,
                ))
            }
            Some(text) => Ok(CommentDecoded::FailingItsCheck(
                text,
                decoded.extent,
                decoded.read,
                decoded.whole,
            )),
            None => Ok(CommentDecoded::NotDecoded(vec![Limit::DamagedStructure])),
        }
    }

    fn check_holds(&self, comment: &CommentData) -> Result<bool, ModuleError> {
        let length = comment.data.length_stored().min(LARGEST_COMMENT_READ);
        match comment.check {
            None => Ok(true),
            Some(listed) => Ok(holds_for_the_bytes_present(
                listed,
                &self.object,
                comment.data.at,
                length,
            )?),
        }
    }

    fn after_the_test(
        &mut self,
        Tested { file, owed }: Tested,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let outcome = self.outcome_of(&file, context)?;
        if names_a_missing_volume_beside(&file, &outcome) {
            self.not_scanned(NotScanned::MissingVolume, context);
        }
        self.hand_on(outcome, owed, context);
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
        let in_a_volume = self.in_a_volume();
        let walk_ends_or = |outcome: EntryOutcome| {
            if in_a_volume && file.split_after {
                EntryOutcome::SkippedWhereTheRequiredWalkEnds(outcome.not_scanned_because())
            } else {
                outcome
            }
        };
        if file.entry == EntryKind::Directory {
            return Ok(walk_ends_or(EntryOutcome::HoldsNoFile));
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
            return Ok(EntryOutcome::HoldsNoFile);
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
            EntryKind::Directory | EntryKind::Link => return Ok(EntryOutcome::HoldsNoFile),
        }
        if file.encrypted() {
            return Ok(EntryOutcome::NotScanned(NotScanned::Encrypted));
        }
        if file.split_before || file.split_after {
            return Ok(EntryOutcome::NotScanned(NotScanned::MissingVolume));
        }
        self.content_outcome(file, context.largest_file(), context)
    }

    fn in_a_volume(&self) -> bool {
        match &self.state {
            State::Walking(walk) => walk.main.is_some_and(|main| main.volume),
            State::Unopened | State::Finished => false,
        }
    }

    fn stream_of(&self) -> StreamOfAFile {
        match &self.state {
            State::Walking(walk)
                if walk.main.is_some_and(|main| main.volume) && !walk.a_stream_began_here =>
            {
                StreamOfAFile::BeginsInAnEarlierVolume
            }
            State::Walking(_) | State::Unopened | State::Finished => StreamOfAFile::BeginsHere,
        }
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
            Content::Stored => {
                if !file.data.holds_all_it_declares() {
                    named_where_a_scan_says_what_it_left_out(
                        self.found_by(),
                        Limit::DamagedStructure,
                        context,
                    );
                }
                self.stored(file)
            }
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
        self.outcome_of_decoded(file, decoded, found_by, context)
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
            match self.outcome_of_decoded(file, decoded, FoundBy::DebarAlone, context)? {
                scannable @ EntryOutcome::Decoded(_) => {
                    EntryOutcome::Unproved(NotScanned::Unproved, Box::new(scannable))
                }
                outcome => {
                    self.not_scanned(NotScanned::Unproved, context);
                    outcome
                }
            },
        )
    }

    fn outcome_of_decoded(
        &mut self,
        file: &FileHeader,
        decoded: Decoded,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<EntryOutcome, ModuleError> {
        let check_held = decoded.digest.and_then(|digest| digest.check_holds) == Some(true);
        if let Some(walk) = self.walk_mut() {
            walk.a_stream_began_here |= check_held;
        }
        outcome_of_decoded(file, decoded, found_by, self.stream_of(), context)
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
        let wanted = Wanted {
            most_kept,
            found_by,
            listed_check: file.listed_check,
        };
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
                    wanted,
                    context,
                )?
            }
            Decoder::Rar5(window) => decoders
                .rar5
                .decoded(archive, &file.data, window, wanted, context)?,
            Decoder::NothingDecoded => return Ok(None),
        }))
    }

    fn stored_and_proved(&self, file: &FileHeader) -> Result<EntryOutcome, ModuleError> {
        let outcome = self.stored(file);
        let present = match &outcome {
            EntryOutcome::Scanned(bytes) | EntryOutcome::CutShort(bytes) => *bytes,
            EntryOutcome::Decoded(_)
            | EntryOutcome::HoldsNoFile
            | EntryOutcome::DecodedToNothing(_)
            | EntryOutcome::NothingToScan
            | EntryOutcome::NotScanned(_)
            | EntryOutcome::Unproved(..)
            | EntryOutcome::SkippedWhereTheRequiredWalkEnds(_)
            | EntryOutcome::WalkEnded => return Ok(outcome),
        };
        let proof = proof_of(file, present.length, || {
            file.listed_check.map_or(Ok(false), |listed| {
                Ok(holds_for_the_bytes_present(
                    listed,
                    &self.object,
                    present.offset,
                    present.length,
                )?)
            })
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

    fn hand_on(&mut self, outcome: EntryOutcome, owed: ContentOwed, context: &mut ModuleContext) {
        match outcome {
            EntryOutcome::Scanned(bytes) => self.stored_part(bytes, owed),
            EntryOutcome::CutShort(bytes) => {
                self.not_scanned(NotScanned::Damaged, context);
                self.stored_part(bytes, owed);
            }
            EntryOutcome::Decoded(file) => {
                let from = read_from(file.read, context);
                self.pending.push_back(owed.handed_on_as(child_found_by(
                    file.found_by,
                    PartBytes::Decoded {
                        kept: file.bytes,
                        from,
                        ended: file.ended,
                    },
                )));
            }
            EntryOutcome::HoldsNoFile => {
                owed.was_never_of_this_format("a directory or a link");
            }
            EntryOutcome::DecodedToNothing(read) => {
                let mut lies = WhereItLies::noted_in(context.accounts());
                lies.read_on_from(read);
                context
                    .decoded_run(0)
                    .was_decoded_from(lies, DecodingEnd::WhereTheFormatEndsIt);
                holds_no_bytes(owed);
            }
            EntryOutcome::NothingToScan => {}
            EntryOutcome::NotScanned(reason) => {
                self.not_scanned(reason, context);
            }
            EntryOutcome::Unproved(reason, outcome) => {
                self.not_scanned(reason, context);
                if context.unproved_extra_content() == UnprovedExtraContent::Scanned {
                    self.hand_on(*outcome, owed, context);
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

    fn stored_part(&mut self, stored: Stored, owed: ContentOwed) {
        if stored.length == 0 {
            holds_no_bytes(owed);
            return;
        }
        let bytes = PartBytes::Window {
            offset: stored.offset,
            length: stored.length,
        };
        self.pending
            .push_back(owed.handed_on_as(child_found_by(self.found_by(), bytes)));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stored {
    offset: u64,
    length: u64,
}

struct DecodedFile {
    bytes: Rc<dyn ObjectBytes>,
    found_by: FoundBy,
    read: ObjectWindow,
    ended: DecodingEnd,
}

#[must_use]
enum EntryOutcome {
    Scanned(Stored),
    Decoded(DecodedFile),
    CutShort(Stored),
    HoldsNoFile,
    DecodedToNothing(ObjectWindow),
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
    stream: StreamOfAFile,
    context: &mut ModuleContext,
) -> Result<EntryOutcome, ModuleError> {
    let whole = !decoded
        .limits
        .iter()
        .any(|limit| matches!(limit, Limit::DamagedStructure | Limit::UndecodedCompression));
    let nothing_named = decoded.limits.is_empty();
    let not_decoded_because = match stream {
        StreamOfAFile::BeginsInAnEarlierVolume if context.records_wanted() => Limit::MissingVolume,
        StreamOfAFile::BeginsInAnEarlierVolume | StreamOfAFile::BeginsHere => {
            Limit::DamagedStructure
        }
    };
    for limit in decoded.limits {
        let limit = match limit {
            Limit::DamagedStructure => not_decoded_because,
            limit => limit,
        };
        context.reached_silently_where_found(found_by, limit);
    }
    let read = ObjectWindow {
        offset: file.data.at,
        length: decoded.read.packed_bytes,
    };
    let holds_what_it_declares = file
        .data
        .declared_size
        .is_none_or(|declared| declared <= decoded.produced)
        && decoded
            .digest
            .and_then(|digest| digest.check_holds)
            .unwrap_or(true);
    if nothing_named && !holds_what_it_declares {
        named_where_a_scan_says_what_it_left_out(found_by, not_decoded_because, context);
    }
    let Some(bytes) = decoded.bytes else {
        let ended_empty = file.data.is_empty()
            || (nothing_named
                && holds_what_it_declares
                && decoded.produced == 0
                && !decoded.read.more_than_declared);
        return Ok(if ended_empty {
            EntryOutcome::DecodedToNothing(read)
        } else {
            EntryOutcome::NothingToScan
        });
    };
    let proof_wanted = proof_is_wanted(found_by, context);
    let outcome = EntryOutcome::Decoded(DecodedFile {
        bytes,
        found_by,
        read,
        ended: end_of(decoded.read),
    });
    Ok(match decoded.digest.filter(|_| proof_wanted) {
        Some(digest) if whole => proved_or_named(
            proof_of(file, digest.produced, || {
                Ok(digest.check_holds == Some(true))
            })?,
            outcome,
        ),
        Some(_) => proved_or_named(ExtractionProof::FailsItsCheck, outcome),
        None => outcome,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOfAFile {
    BeginsHere,
    BeginsInAnEarlierVolume,
}

const fn begins_a_stream(file: &FileHeader, archive_is_solid: bool) -> bool {
    let continues_one = match file.data.content {
        Content::Compressed(Decoder::Rar4(Rar4Compression {
            method: Rar4Method::Rar15,
            ..
        }))
        | Content::Refused(Decoder::Rar4(Rar4Compression {
            method: Rar4Method::Rar15,
            ..
        })) => archive_is_solid,
        Content::Compressed(
            Decoder::Rar4(Rar4Compression { solid, .. })
            | Decoder::Rar5(Rar5Compression { solid, .. }),
        )
        | Content::Refused(
            Decoder::Rar4(Rar4Compression { solid, .. })
            | Decoder::Rar5(Rar5Compression { solid, .. }),
        ) => solid,
        Content::Stored
        | Content::Compressed(Decoder::NothingDecoded)
        | Content::Refused(Decoder::NothingDecoded) => return false,
    };
    !continues_one && !file.split_before
}

fn holds_no_bytes(owed: ContentOwed) {
    owed.was_never_of_this_format("a file of no bytes");
}

const fn failing_its_check_is_scanned(comment: &CommentData, context: &ModuleContext) -> bool {
    match comment.check {
        Some(ListedCheck::Blake2sp(_)) => context.content_the_reference_passes_over_is_scanned(),
        Some(ListedCheck::Crc32(_) | ListedCheck::LowCrc16(_) | ListedCheck::Rar14Checksum(_))
        | None => match context.unproved_extra_content() {
            UnprovedExtraContent::Scanned => true,
            UnprovedExtraContent::LeftOut => false,
        },
    }
}

fn extent_of_a_stored_comment(
    stored: &Object<'_>,
    context: &ModuleContext,
) -> Result<ContentExtent, InputError> {
    let Some(accounts) = context.accounts() else {
        return Ok(ContentExtent::new());
    };
    match ContentExtent::of(&accounts.read_apart(stored)) {
        Err(InputError::WorkSpent) => Ok(ContentExtent::new()),
        extent => extent,
    }
}

const fn window_read(comment: &CommentData, reading: Reading) -> ObjectWindow {
    ObjectWindow {
        offset: comment.data.at,
        length: reading.packed_bytes,
    }
}

const fn end_of(reading: Reading) -> DecodingEnd {
    if reading.more_than_declared {
        DecodingEnd::BeforeIt
    } else {
        DecodingEnd::WhereTheFormatEndsIt
    }
}

fn named_where_a_scan_says_what_it_left_out(
    found_by: FoundBy,
    limit: Limit,
    context: &mut ModuleContext,
) {
    if context.records_wanted() {
        context.reached_silently_where_found(found_by, limit);
    }
}

fn read_from(read: ObjectWindow, context: &ModuleContext) -> ReadFrom {
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(read);
    ReadFrom::TheObject(Box::new(lies))
}

const fn child_found_by(found_by: FoundBy, bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}

fn unproved_by_its_header(outcome: EntryOutcome) -> EntryOutcome {
    match outcome {
        EntryOutcome::Scanned(_) | EntryOutcome::CutShort(_) | EntryOutcome::Decoded(_) => {
            EntryOutcome::Unproved(NotScanned::Damaged, Box::new(outcome))
        }
        EntryOutcome::Unproved(_, scannable) => {
            EntryOutcome::Unproved(NotScanned::Damaged, scannable)
        }
        EntryOutcome::HoldsNoFile
        | EntryOutcome::DecodedToNothing(_)
        | EntryOutcome::NothingToScan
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
        | EntryOutcome::Decoded(_)
        | EntryOutcome::CutShort(_)
        | EntryOutcome::Unproved(..)
        | EntryOutcome::HoldsNoFile
        | EntryOutcome::DecodedToNothing(_)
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
            | Self::Decoded(_)
            | Self::CutShort(_)
            | Self::HoldsNoFile
            | Self::DecodedToNothing(_)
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

enum WholeCommentRead<'o> {
    Stored(Object<'o>),
    Decoded(WholeComment),
}

struct CommentRead<'o> {
    text: Vec<u8>,
    found_by: FoundBy,
    extent: ContentExtent,
    reading: Reading,
    whole: WholeCommentRead<'o>,
}

enum CommentDecoded {
    Whole(Vec<u8>, ContentExtent, Reading, WholeComment),
    FailingItsCheck(Vec<u8>, ContentExtent, Reading, WholeComment),
    NotDecoded(Vec<Limit>),
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;

    use debar_image::{FoundBy, ObjectKind};
    use debar_matching::{ScanStop, StopReason, WorkMeter};
    use debar_platform::input::InputError;

    use super::Decoders;
    use super::{CommentState, Entries, HeadersWhileOpening, State, Walk};
    use crate::beyond_the_reference::contained_beyond_the_reference;
    use crate::context::{ContextOfTheObject, ModuleContext, WorkBeyondTheReference};
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::{Limit, Reached, Room};
    use crate::module::ModuleError;
    use crate::object::Object;
    use crate::rar::headers::Format;

    fn context(held: &ProducedBytesHeld) -> ModuleContext<'_> {
        context_charged_to(held, WorkMeter::unlimited())
    }

    fn context_charged_to(held: &ProducedBytesHeld, work: WorkMeter) -> ModuleContext<'_> {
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
            work,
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
                headers_while_opening: HeadersWhileOpening::Whole,
                a_stream_began_here: false,
                last_block_proved_whole: false,
                latest_stated_check: None,
                found_by,
            }),
            pending: VecDeque::new(),
            beside_the_walk: VecDeque::new(),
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
        let extra = ExtraWork(WorkMeter::allowing(1));
        assert!(extra.0.charge_within_the_budget(2).is_err());
        let mut context = context(&held).metering_work_beyond_the_reference_by(&extra);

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

    #[test]
    fn the_limit_named_for_extra_content_is_the_one_whose_work_ran_out() {
        let held = ProducedBytesHeld::default();
        let extra = ExtraWork(WorkMeter::allowing(1));
        let spent = || Err::<(), _>(ModuleError::Input(InputError::WorkSpent));

        let mut with_required_work_left =
            context(&held).metering_work_beyond_the_reference_by(&extra);
        let left_out = contained_beyond_the_reference(
            FoundBy::DebarAlone,
            spent(),
            &mut with_required_work_left,
        );
        assert!(matches!(left_out, Ok(None)));
        assert_eq!(
            with_required_work_left.into_refusals(),
            [Reached::BeyondTheReference(Limit::ScanTime)]
        );

        let none_left = WorkMeter::allowing(1);
        none_left.refuse_further_work();
        let mut with_none_left =
            context_charged_to(&held, none_left).metering_work_beyond_the_reference_by(&extra);
        let ended =
            contained_beyond_the_reference(FoundBy::DebarAlone, spent(), &mut with_none_left);
        assert!(matches!(
            ended,
            Err(ModuleError::Input(InputError::WorkSpent))
        ));
        assert_eq!(with_none_left.into_refusals(), Vec::<Reached>::new());
    }

    #[test]
    fn extra_content_no_store_took_for_want_of_its_work_is_named_by_that_work() {
        let held = ProducedBytesHeld::default();
        let extra = ExtraWork(WorkMeter::allowing(1));
        let mut context = context(&held).metering_work_beyond_the_reference_by(&extra);

        context.reached_beyond_the_reference(Limit::ScanTime);
        assert!(extra.0.charge_within_the_budget(2).is_err());
        context.reached_beyond_the_reference(Limit::ScanTime);

        assert_eq!(
            context.into_refusals(),
            [
                Reached::BeyondTheReference(Limit::ScanTime),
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
