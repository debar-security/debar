use std::rc::Rc;

use debar_image::FoundBy;

use crate::context::{ModuleContext, PartOutcome};
use crate::document_at_a_hook_point::{DocumentPointReached, ObjectExtracted};
use crate::facts::{DocumentAction, EncryptedContent, Fact, LeftByASwitch, ScriptLanguage};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::Object;
use crate::pdf::ciphers::KeyInUse;
use crate::pdf::document::DocumentBytes;
use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::document_seen_by_programs::DocumentSeenByPrograms;
use crate::pdf::extraction::{
    Extracted, Extraction, PageText, PageTextBytes, PageTextWanted, Wanted, page_text_bytes,
};
use crate::pdf::object_streams::ObjectStreams;
use crate::pdf::objects::{Home, LeftAtTheCount, Mark, ObjectTable};
use crate::pdf::opening::{ObjectsFound, Opening, WordOnEncryption};
use crate::pdf::past_the_count::{Before, PastTheCount, ReadingPastTheCount};
use crate::pdf::reading_by_the_format::{
    ReadByTheReference, ReadingByTheFormat, Until, is_read_by_the_format_too,
};
use crate::pdf::security_handler::EncryptionTried;
use crate::pdf::walk_without_programs::{WalkWithPrograms, WalkWithoutPrograms, WalkingAgain};

pub enum DocumentParts<'o> {
    Unopened(Object<'o>),
    BeforeItsObjects(Box<Opening<'o>>),
    ItsObjectsAreFound(Box<OpenDocument<'o>>),
    Open(Box<OpenDocument<'o>>),
    Finished(Vec<ModuleOutput<'o>>),
}

pub struct OpenDocument<'o> {
    document: DocumentBytes<'o>,
    header: u64,
    table: ObjectTable,
    left_at_the_count: Option<LeftAtTheCount>,
    past_the_count: Option<Box<PastTheCount<'o>>>,
    streams: ObjectStreams<'o>,
    flags: DocumentFlags,
    encrypted: bool,
    encryption: EncryptionTried,
    word_on_encryption: WordOnEncryption,
    seen_by_programs: Option<Rc<DocumentSeenByPrograms>>,
    walk_with_programs: Option<WalkWithPrograms>,
    next: usize,
    stage: Stage<'o>,
    refused_walk_state_named: bool,
    read_by_the_reference: Option<ReadByTheReference>,
    by_the_format: ReadingByTheFormat<'o>,
    lzw_streams_left_encoded: bool,
    after_its_end: AfterPrograms,
}

enum Stage<'o> {
    ProgramsRanBeforeExtraction,
    Extraction(HandedOnLast<'o>),
    ProgramsRanAtItsEnd(Until),
    WalkedWithoutPrograms(Until, Box<WalkWithoutPrograms<'o>>),
    BeyondTheReference(Until),
}

enum HandedOnLast<'o> {
    Nothing,
    AnObject {
        page_text: PageText<'o>,
        read_by_programs: Option<ObjectExtracted>,
    },
    ThePointOfAnObject(PageText<'o>),
    APageText,
}

impl<'o> PartSource<'o> for DocumentParts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(self, Self::Finished(Vec::new())) {
                Self::Unopened(object) => {
                    let Some(mut opening) = Opening::of(&object, context)? else {
                        return Ok(None);
                    };
                    if context.gives_its_hook_points() {
                        let point = opening.point_before_its_objects()?;
                        *self = Self::BeforeItsObjects(Box::new(opening));
                        return Ok(Some(point));
                    }
                    if let Some(output) = self.finds_the_objects_of(opening, context)? {
                        return Ok(Some(output));
                    }
                }
                Self::BeforeItsObjects(opening) => {
                    if after_programs(context) == AfterPrograms::ReadsNoMore {
                        return Ok(None);
                    }
                    if let Some(output) = self.finds_the_objects_of(*opening, context)? {
                        return Ok(Some(output));
                    }
                }
                Self::ItsObjectsAreFound(mut open) => {
                    let point = open.point(DocumentPointReached::ItsObjectsAreFound);
                    if point.is_some() {
                        open.stage = Stage::ProgramsRanBeforeExtraction;
                    }
                    *self = Self::Open(open);
                    if point.is_some() {
                        return Ok(point);
                    }
                }
                Self::Open(mut open) => match open.next_output(context)? {
                    Next::Output(output) => {
                        *self = Self::Open(open);
                        return Ok(Some(output));
                    }
                    Next::Stopped => return Ok(None),
                    Next::Ended => *self = Self::Finished(open.ending(context)),
                },
                Self::Finished(mut left) => {
                    let output = left.pop();
                    *self = Self::Finished(left);
                    return Ok(output);
                }
            }
        }
    }
}

impl<'o> DocumentParts<'o> {
    fn finds_the_objects_of(
        &mut self,
        opening: Opening<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let mut open = OpenDocument::of(opening.finds_its_objects()?, context);
        open.lzw_streams_left_encoded = open
            .table
            .lzw_streams_follow(context.content_switches().lzw_streams);
        if open.may_be_opened_otherwise() {
            context.reached_silently(Limit::DamagedStructure);
        }
        let told_encrypted = open.told_encrypted(context);
        *self = Self::ItsObjectsAreFound(Box::new(open));
        Ok(told_encrypted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterPrograms {
    GoesOn,
    ReadsNoMore,
}

fn after_programs(context: &ModuleContext) -> AfterPrograms {
    if context.last_part() == Some(PartOutcome::StoppedByAProgram) {
        AfterPrograms::ReadsNoMore
    } else {
        AfterPrograms::GoesOn
    }
}

enum Next<'o> {
    Output(ModuleOutput<'o>),
    Stopped,
    Ended,
}

impl<'o> OpenDocument<'o> {
    fn of(found: ObjectsFound<'o>, context: &ModuleContext) -> Self {
        Self {
            walk_with_programs: found
                .seen_by_programs
                .is_some()
                .then(|| WalkWithPrograms::within(context.regenerated_reading())),
            document: found.document,
            header: found.header,
            table: found.table,
            left_at_the_count: found.left_at_the_count,
            past_the_count: None,
            streams: found.streams,
            flags: found.flags,
            encrypted: found.encrypted,
            encryption: found.encryption,
            word_on_encryption: found.word_on_encryption,
            seen_by_programs: found.seen_by_programs,
            next: 0,
            stage: Stage::Extraction(HandedOnLast::Nothing),
            refused_walk_state_named: false,
            read_by_the_reference: None,
            by_the_format: ReadingByTheFormat::default(),
            lzw_streams_left_encoded: false,
            after_its_end: AfterPrograms::GoesOn,
        }
    }

    fn point(&mut self, reached: DocumentPointReached) -> Option<ModuleOutput<'o>> {
        let seen = Rc::clone(self.seen_by_programs.as_ref()?);
        seen.exchange_tables(&mut self.table);
        seen.show_flags(self.flags);
        Some(ModuleOutput::DocumentHookPoint {
            reached,
            document: seen,
        })
    }

    fn point_at_its_end(&mut self) -> Option<ModuleOutput<'o>> {
        (self.flags != DocumentFlags::NONE)
            .then(|| self.point(DocumentPointReached::ItsExtractionEnded))
            .flatten()
    }

    fn take_back_from_programs(&mut self) {
        if let Some(seen) = &self.seen_by_programs {
            seen.exchange_tables(&mut self.table);
            self.flags = seen.flags_left();
        }
    }

    fn told_encrypted(&self, context: &mut ModuleContext) -> Option<ModuleOutput<'o>> {
        let is_told = match self.word_on_encryption {
            WordOnEncryption::AsRead => self.still_encrypted(),
            WordOnEncryption::LeftByAProgram => {
                self.flags.has(DocumentFlag::Encrypted)
                    && !self.flags.has(DocumentFlag::Decryptable)
            }
        };
        if self.still_encrypted() && !is_told {
            context.reached_silently(Limit::DamagedStructure);
        }
        is_told.then(is_still_encrypted)
    }

    const fn still_encrypted(&self) -> bool {
        self.encrypted && !matches!(self.encryption, EncryptionTried::Opened(_))
    }

    const fn may_be_opened_otherwise(&self) -> bool {
        matches!(&self.encryption, EncryptionTried::Opened(opened) if !opened.is_confirmed)
    }

    fn next_output(&mut self, context: &mut ModuleContext) -> Result<Next<'o>, ModuleError> {
        loop {
            let nothing_waits = Stage::Extraction(HandedOnLast::Nothing);
            let output = match std::mem::replace(&mut self.stage, nothing_waits) {
                Stage::ProgramsRanBeforeExtraction => {
                    self.take_back_from_programs();
                    if after_programs(context) == AfterPrograms::ReadsNoMore {
                        return Ok(Next::Stopped);
                    }
                    None
                }
                Stage::Extraction(handed_on_last) => {
                    self.name_refused_walk_state(FoundBy::TheReference, context);
                    self.next_output_of_extraction(handed_on_last, context)?
                }
                Stage::ProgramsRanAtItsEnd(until) => {
                    self.take_back_from_programs();
                    self.after_its_end = after_programs(context);
                    self.goes_on_once_extracted(until, context)?
                }
                Stage::WalkedWithoutPrograms(until, walk) => {
                    self.next_output_without_programs(until, walk, context)?
                }
                Stage::BeyondTheReference(until) => {
                    self.name_refused_walk_state(FoundBy::TheReference, context);
                    let part = self.next_part_beyond_the_reference(until, context)?;
                    self.stage = Stage::BeyondTheReference(until);
                    if part.is_none() {
                        return Ok(match until {
                            Until::TheObjectAt(_) if !self.table.refused_for_memory() => {
                                Next::Stopped
                            }
                            Until::TheObjectAt(_) | Until::TheEnd => Next::Ended,
                        });
                    }
                    part.map(ModuleOutput::Part)
                }
            };
            if let Some(output) = output {
                return Ok(Next::Output(output));
            }
        }
    }

    fn next_output_of_extraction(
        &mut self,
        handed_on_last: HandedOnLast<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let until = match self.next_output_by_the_reference(handed_on_last, context)? {
            Next::Output(output) => return Ok(Some(output)),
            Next::Stopped => Until::TheObjectAt(self.start_of_the_object_last_taken()),
            Next::Ended => {
                let until = self.ended_by_the_reference();
                let point = self.point_at_its_end();
                if point.is_some() {
                    self.stage = Stage::ProgramsRanAtItsEnd(until);
                    return Ok(point);
                }
                until
            }
        };
        self.goes_on_once_extracted(until, context)
    }

    fn goes_on_once_extracted(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(mut walk) = self.walk_a_program_may_have_changed(context) {
            self.without_programs(&mut walk, |walk, extraction| {
                walk.starts(extraction, context)
            })?;
            self.stage = Stage::WalkedWithoutPrograms(until, Box::new(walk));
            return Ok(None);
        }
        self.goes_beyond_the_reference(until, context)
    }

    fn walk_a_program_may_have_changed(
        &mut self,
        context: &mut ModuleContext,
    ) -> Option<WalkWithoutPrograms<'o>> {
        let walked = self.walk_with_programs.take()?;
        let a_mark_was_changed = self
            .seen_by_programs
            .as_ref()
            .is_some_and(|seen| seen.a_mark_that_decides_extraction_was_changed());
        if !a_mark_was_changed && !walked.used_another_key() || context.scan_stopped() {
            return None;
        }
        let readings = self.by_the_format.takes_what_was_remembered();
        WalkWithoutPrograms::after(walked, readings, &self.document, context)
    }

    fn without_programs<T>(
        &mut self,
        walk: &mut WalkWithoutPrograms<'o>,
        read: impl FnOnce(&mut WalkingAgain<'o>, &mut Extraction<'_, 'o>) -> T,
    ) -> T {
        let WalkWithoutPrograms {
            document,
            flags,
            walk,
        } = walk;
        let extraction = self.extraction();
        read(
            walk,
            &mut Extraction {
                document,
                flags,
                key: extraction
                    .decryption
                    .map_or(KeyInUse::NotUsed, KeyInUse::Known),
                ..extraction
            },
        )
    }

    fn next_output_without_programs(
        &mut self,
        until: Until,
        mut walk: Box<WalkWithoutPrograms<'o>>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let part = self.without_programs(&mut walk, |walk, extraction| {
            walk.next_part(extraction, context)
        })?;
        self.name_refused_walk_state(FoundBy::TheReference, context);
        if let Some(part) = part {
            self.stage = Stage::WalkedWithoutPrograms(until, walk);
            return Ok(Some(ModuleOutput::Part(part)));
        }
        self.lzw_streams_left_encoded |= walk.walk.left_an_lzw_stream_encoded();
        for flag in [
            DocumentFlag::LaunchesAProgram,
            DocumentFlag::OpensWithAnAction,
        ] {
            if walk.flags.has(flag) {
                self.flags.set(flag);
            }
        }
        self.goes_beyond_the_reference(until, context)
    }

    fn goes_beyond_the_reference(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        self.stage = Stage::BeyondTheReference(until);
        self.finds_more_than_the_count(until, context)
    }

    fn next_part_beyond_the_reference(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if let Some(part) = self.next_part_past_the_count(context)? {
            return Ok(Some(part));
        }
        if !self.is_read_beyond_the_reference(context) {
            return Ok(None);
        }
        self.extraction().next_part_by_the_format(until, context)
    }

    fn finds_more_than_the_count(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if until != Until::TheEnd || !self.is_read_beyond_the_reference(context) {
            return Ok(None);
        }
        self.goes_past_the_count(context)?;
        Ok(if self.still_encrypted() {
            self.told_encrypted(context)
        } else {
            None
        })
    }

    fn ended_by_the_reference(&mut self) -> Until {
        self.flags.let_go_of_damage_an_encryption_explains();
        if self.table.refused_for_memory() {
            Until::TheObjectAt(self.start_after_the_last_object_found())
        } else {
            Until::TheEnd
        }
    }

    fn is_read_beyond_the_reference(&self, context: &ModuleContext) -> bool {
        !self.still_encrypted() && is_read_by_the_format_too(context)
    }

    fn goes_past_the_count(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.left_at_the_count.is_none() && !self.streams.one_was_left_at_the_count() {
            return Ok(());
        }
        self.extraction().objects_are_found_by_the_format(context)?;
        self.past_the_count = PastTheCount::of(
            &self.document,
            &Before {
                table: &self.table,
                left_in_the_document: self.left_at_the_count,
            },
            context,
        )
        .map(Box::new);
        self.with_what_is_past_the_count(|reading, extraction| {
            reading.find_the_objects(extraction, context)
        })
        .transpose()?;
        let Some(past_the_count) = &mut self.past_the_count else {
            return Ok(());
        };
        self.encrypted |= past_the_count.document.encrypt_key_seen();
        past_the_count.document.stop_watching_for_an_encrypt_key();
        Ok(())
    }

    fn with_what_is_past_the_count<T>(
        &mut self,
        read: impl FnOnce(&mut ReadingPastTheCount<'o>, &mut Extraction<'_, 'o>) -> T,
    ) -> Option<T> {
        let mut past_the_count = self.past_the_count.take()?;
        let PastTheCount {
            document,
            flags,
            reading,
        } = &mut *past_the_count;
        let extraction = self.extraction();
        let read = read(
            reading,
            &mut Extraction {
                document,
                flags,
                key: extraction
                    .decryption
                    .map_or(KeyInUse::NotUsed, KeyInUse::Known),
                ..extraction
            },
        );
        self.lzw_streams_left_encoded |= reading.left_an_lzw_stream_encoded();
        self.past_the_count = Some(past_the_count);
        Some(read)
    }

    fn next_part_past_the_count(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let part = self
            .with_what_is_past_the_count(|reading, extraction| {
                reading.next_part(extraction, context)
            })
            .transpose()?
            .flatten();
        if self.past_the_count.is_some() {
            self.name_refused_walk_state(FoundBy::DebarAlone, context);
        }
        Ok(part)
    }

    fn start_after_the_last_object_found(&self) -> u64 {
        self.table
            .objects()
            .iter()
            .filter(|object| object.home == Home::Document)
            .map(|object| object.start.saturating_add(1))
            .max()
            .unwrap_or(0)
    }

    fn start_of_the_object_last_taken(&self) -> u64 {
        self.next
            .checked_sub(1)
            .and_then(|last| self.table.get(last))
            .filter(|object| object.home == Home::Document)
            .map_or(u64::MAX, |object| object.start)
    }

    fn next_output_by_the_reference(
        &mut self,
        handed_on_last: HandedOnLast<'o>,
        context: &mut ModuleContext,
    ) -> Result<Next<'o>, ModuleError> {
        match handed_on_last {
            HandedOnLast::Nothing => {}
            HandedOnLast::AnObject {
                page_text,
                read_by_programs,
            } => {
                if refused(context) {
                    return Ok(Next::Stopped);
                }
                if let Some(extracted) = read_by_programs
                    && let Some(point) =
                        self.point(DocumentPointReached::AnObjectIsExtracted(extracted))
                {
                    self.stage = Stage::Extraction(HandedOnLast::ThePointOfAnObject(page_text));
                    return Ok(Next::Output(point));
                }
                if let Some(after) = self.page_text_read(page_text, context)? {
                    return Ok(after);
                }
            }
            HandedOnLast::ThePointOfAnObject(page_text) => {
                self.take_back_from_programs();
                if let Some(after) = self.page_text_read(page_text, context)? {
                    return Ok(after);
                }
            }
            HandedOnLast::APageText => {
                if refused(context) {
                    return Ok(Next::Stopped);
                }
            }
        }
        loop {
            if self.next >= self.table.len() {
                return Ok(Next::Ended);
            }
            let index = self.next;
            self.next = self.next.saturating_add(1);
            self.read_by_the_reference = None;
            let extracted = self.extract_with_programs(index, context);
            if let Some(read) = self.read_by_the_reference.take()
                && self.is_read_beyond_the_reference(context)
            {
                self.by_the_format.remember(index, read, context);
            }
            self.name_refused_walk_state(FoundBy::TheReference, context);
            self.document.take_failure()?;
            match extracted? {
                Extracted::Part { bytes, page_text } => {
                    let read_by_programs = (self.seen_by_programs.is_some() && bytes.length() > 0)
                        .then(|| bytes.clone());
                    self.stage = Stage::Extraction(HandedOnLast::AnObject {
                        page_text,
                        read_by_programs,
                    });
                    return Ok(Next::Output(child(bytes.into())));
                }
                Extracted::Refused => return Ok(Next::Stopped),
                Extracted::Nothing => {}
            }
        }
    }

    fn extract_with_programs(
        &mut self,
        index: usize,
        context: &mut ModuleContext,
    ) -> Result<Extracted<'o>, ModuleError> {
        let the_key_is_as_read = self.flags.has(DocumentFlag::Decryptable)
            == matches!(self.encryption, EncryptionTried::Opened(_));
        let objects_before = self.table.len();
        let stream_before = self.streams.latest();
        let Some(decided) = self.extraction().decided_for(index) else {
            return Ok(Extracted::Nothing);
        };
        let mut walked = self.walk_with_programs.take();
        let mut extraction = self.extraction();
        if let Some(walked) = &mut walked {
            extraction.page_text_wanted = PageTextWanted::WhereMarkedOnceProgramsRan;
            walked.hands_on(&decided, the_key_is_as_read);
        }
        let extracted = extraction.extract(decided, Wanted::EveryPart, context);
        if let Some(walked) = &mut walked
            && let Some(stream) = self.streams.latest()
            && stream_before != Some(stream)
        {
            walked.found_members(index, stream, objects_before, self.table.len());
        }
        self.walk_with_programs = walked;
        extracted
    }

    fn page_text_read(
        &mut self,
        page_text: PageText<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Next<'o>>, ModuleError> {
        if let Some(walked) = &mut self.walk_with_programs {
            let is_wanted = self
                .next
                .checked_sub(1)
                .and_then(|last| self.table.get(last))
                .is_some_and(|object| object.marks.has(Mark::Contents));
            walked.decides_on_its_page_text(is_wanted);
            if !is_wanted {
                return Ok(None);
            }
        }
        Ok(match page_text_bytes(page_text, context)? {
            PageTextBytes::Kept(text) => {
                self.stage = Stage::Extraction(HandedOnLast::APageText);
                Some(Next::Output(child(PartBytes::Kept(text))))
            }
            PageTextBytes::Refused => Some(Next::Stopped),
            PageTextBytes::NotWanted => None,
        })
    }

    fn extraction(&mut self) -> Extraction<'_, 'o> {
        let still_encrypted = self.still_encrypted();
        let (decryption, tried) = match &self.encryption {
            EncryptionTried::Opened(opened) => (Some(&opened.decryption), Some(&opened.decryption)),
            EncryptionTried::KeptByItsKey(decryption) => (None, Some(decryption)),
            EncryptionTried::WithoutAKey => (None, None),
        };
        let key = if self.flags.has(DocumentFlag::Decryptable) {
            tried.map_or(KeyInUse::Missing, KeyInUse::Known)
        } else {
            KeyInUse::NotUsed
        };
        Extraction {
            document: &self.document,
            header: self.header,
            table: &mut self.table,
            streams: &mut self.streams,
            flags: &mut self.flags,
            decryption,
            key,
            page_text_wanted: PageTextWanted::WhereMarkedBeforeExtraction,
            still_encrypted,
            read_by_the_reference: &mut self.read_by_the_reference,
            by_the_format: &mut self.by_the_format,
        }
    }

    fn name_refused_walk_state(&mut self, found_by: FoundBy, context: &mut ModuleContext) {
        if (self.table.refused_for_memory() || self.streams.refused_for_memory())
            && !self.refused_walk_state_named
        {
            self.refused_walk_state_named = true;
            context.reached_silently_where_found(found_by, Limit::RegeneratedReadingMemory);
        }
    }

    fn ending(&self, context: &ModuleContext) -> Vec<ModuleOutput<'o>> {
        let mut flags = self.flags;
        if let Some(past_the_count) = &self.past_the_count {
            flags.set_every_one_of(past_the_count.flags);
        }
        let mut facts = Vec::new();
        if context.facts_wanted() {
            let marked = |mark: Mark| {
                self.table
                    .objects()
                    .iter()
                    .any(|object| object.marks.has(mark))
                    || self
                        .past_the_count
                        .as_ref()
                        .is_some_and(|past| past.reading.one_was_marked_before(mark))
            };
            if marked(Mark::EmbeddedFile) {
                facts.push(Fact::DocumentAction(DocumentAction::AttachesFile));
            }
            if flags.has(DocumentFlag::LaunchesAProgram) {
                facts.push(Fact::DocumentAction(DocumentAction::LaunchesProgram));
            }
            if flags.has(DocumentFlag::OpensWithAnAction) {
                facts.push(Fact::DocumentAction(DocumentAction::ActsOnOpening));
            }
            if marked(Mark::JavaScript) {
                facts.push(Fact::Script(ScriptLanguage::JavaScript));
            }
        }
        if self.after_its_end == AfterPrograms::GoesOn && flags.has(DocumentFlag::CommonNameEscaped)
        {
            facts.push(Fact::ObfuscatedNames);
        }
        let mut outputs: Vec<ModuleOutput<'o>> =
            facts.into_iter().map(ModuleOutput::Fact).collect();
        if self.lzw_streams_left_encoded || self.by_the_format.left_an_lzw_stream_encoded() {
            outputs.push(ModuleOutput::SwitchedOff(LeftByASwitch::LzwStreams));
        }
        outputs
    }
}

fn refused(context: &ModuleContext) -> bool {
    matches!(context.last_part(), Some(PartOutcome::Refused(_)))
}

const fn is_still_encrypted<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Encrypted {
        content: EncryptedContent::Document,
        decryptable: false,
    })
}

fn child(bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    })
}

#[cfg(test)]
mod changes_of_programs;
#[cfg(test)]
mod flags_told_of_a_document;
#[cfg(test)]
mod words_a_program_reads;

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Write as _;

    use debar_image::ObjectKind;
    use debar_matching::{ByteWork, DecodingWork, WorkMeter};
    use debar_platform::input::ObjectBytes;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use super::DocumentParts;
    use crate::byte_store::StoreInMemory;
    use crate::context::{ContextOfTheObject, ModuleContext, PartOutcome};
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::Room;
    use crate::module::{ModuleOutput, PartBytes, PartSource};
    use crate::object::Object;
    use crate::rtf::DEFAULT_DEEPEST_RTF_OBJECT_DATA;

    const ROOM: u64 = 64 * 1024;
    const SCRIPT_BYTES: usize = 40 * 1024;

    fn context(held: &ProducedBytesHeld) -> ModuleContext<'_> {
        context_within(held, None, ROOM, WorkMeter::unlimited())
    }

    fn context_within(
        held: &ProducedBytesHeld,
        scan_bytes_left: Option<u64>,
        room_to_produce: u64,
        work: WorkMeter,
    ) -> ModuleContext<'_> {
        context_told(held, None, scan_bytes_left, room_to_produce, work)
    }

    pub(super) fn context_after(
        held: &ProducedBytesHeld,
        last_part: Option<PartOutcome>,
        room_to_produce: u64,
        work: WorkMeter,
    ) -> ModuleContext<'_> {
        context_told(held, last_part, None, room_to_produce, work)
    }

    fn context_told(
        held: &ProducedBytesHeld,
        last_part: Option<PartOutcome>,
        scan_bytes_left: Option<u64>,
        room_to_produce: u64,
        work: WorkMeter,
    ) -> ModuleContext<'_> {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left,
                    files_left: None,
                },
                room_to_produce,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: true,
                current_kind: ObjectKind::Pdf,
                text_normalised_in_pieces_of: None,
            },
            last_part,
            work,
            held,
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
        )
        .keeping_produced_bytes_in(&StoreInMemory)
    }

    fn script(number: usize) -> Vec<u8> {
        let mut script = format!("var script{number} = '").into_bytes();
        script.resize(
            SCRIPT_BYTES,
            b'a'.saturating_add(u8::try_from(number).unwrap()),
        );
        script.extend_from_slice(b"';");
        script
    }

    fn pdf_with_scripts_in_an_object_stream_larger_than_the_room(scripts: usize) -> Vec<u8> {
        let bodies: Vec<Vec<u8>> = (0..scripts)
            .map(|number| {
                [
                    b"<< /S /JavaScript /JS (".as_slice(),
                    &script(number),
                    b") >>\n",
                ]
                .concat()
            })
            .collect();
        let mut header = String::new();
        let mut offset = 0usize;
        for (number, body) in (1000..).zip(&bodies) {
            write!(header, "{number} {offset} ").unwrap();
            offset = offset.saturating_add(body.len());
        }
        let mut decoded = header.clone().into_bytes();
        decoded.extend(bodies.concat());
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let data = encoder.finish().unwrap();
        let mut document = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type/ObjStm /N {scripts} /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
            header.len(),
            data.len()
        )
        .into_bytes();
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
        document
    }

    #[test]
    fn what_a_pdf_holds_and_each_part_it_hands_on_stay_within_the_produced_bytes_room() {
        const SCRIPTS: usize = 4;
        let document = pdf_with_scripts_in_an_object_stream_larger_than_the_room(SCRIPTS);
        let held = ProducedBytesHeld::default();
        let mut parts = DocumentParts::Unopened(Object::held(document, WorkMeter::unlimited()));
        let mut scripts_handed_on = Vec::new();

        while let Some(output) = parts.next(&mut context(&held)).unwrap() {
            let ModuleOutput::Part(part) = output else {
                continue;
            };
            let handed_on = match &part.bytes {
                PartBytes::Produced(bytes) => bytes.clone(),
                PartBytes::Regenerable(bytes) => {
                    let mut all = vec![0u8; usize::try_from(bytes.length()).unwrap()];
                    bytes.read_at(0, &mut all).unwrap();
                    all
                }
                PartBytes::Kept(bytes)
                | PartBytes::KeptCopy { kept: bytes, .. }
                | PartBytes::Decoded { kept: bytes, .. } => {
                    let mut all = vec![0u8; usize::try_from(bytes.length()).unwrap()];
                    bytes.read_at(0, &mut all).unwrap();
                    all
                }
                PartBytes::Window { .. } | PartBytes::HeldElsewhere { .. } => Vec::new(),
            };
            let produced = match &part.bytes {
                PartBytes::Produced(bytes) => bytes.length(),
                _ => 0,
            };
            assert!(
                held.bytes().saturating_add(produced) <= ROOM,
                "{} bytes held and {produced} handed on, in a room of {ROOM}",
                held.bytes()
            );
            if handed_on.starts_with(b"var script") {
                scripts_handed_on.push(handed_on);
            }
        }

        assert_eq!(
            scripts_handed_on,
            (0..SCRIPTS).map(script).collect::<Vec<_>>()
        );
    }

    fn page_of_content(content: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content).unwrap();
        let data = encoder.finish().unwrap();
        let mut document = format!(
            "%PDF-1.4\n1 0 obj\n<< /Type /Page /Contents 2 0 R >>\nendobj\n2 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
            data.len()
        )
        .into_bytes();
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
        document
    }

    #[test]
    fn page_content_is_decoded_once_and_its_page_text_read_from_the_kept_content() {
        const CONTENT_BYTES: usize = 80 * 1024;
        const ROOM_FOR_A_PART: u64 = 100 * 1024;
        const ROOM_TO_PRODUCE: u64 = 1024 * 1024;
        let mut content = Vec::new();
        let mut line = 0usize;
        while content.len() < CONTENT_BYTES {
            content.extend_from_slice(
                format!("BT 72 712 Td (line {line} of the page) Tj ET\n").as_bytes(),
            );
            line = line.saturating_add(1);
        }
        content.truncate(CONTENT_BYTES);
        let kept_and_work_spent = |content: &[u8]| {
            let work = WorkMeter::unlimited();
            let held = ProducedBytesHeld::default();
            let mut parts =
                DocumentParts::Unopened(Object::held(page_of_content(content), work.clone()));
            let mut kept = 0usize;

            while let Some(output) = parts
                .next(&mut context_within(
                    &held,
                    Some(ROOM_FOR_A_PART),
                    ROOM_TO_PRODUCE,
                    work.clone(),
                ))
                .unwrap()
            {
                if let ModuleOutput::Part(part) = output
                    && matches!(part.bytes, PartBytes::Kept(_))
                {
                    kept = kept.saturating_add(1);
                }
            }

            (kept, work.spent())
        };

        let (kept, spent) = kept_and_work_spent(&content);
        let (_, spent_with_one_line) = kept_and_work_spent(b"BT (one line) Tj ET\n");
        let spent_on_the_content = spent - spent_with_one_line;
        let bytes = u64::try_from(CONTENT_BYTES).unwrap();
        let from_bytes = u64::try_from(page_of_content(&content).len()).unwrap();
        let decoding = WorkMeter::unlimited();
        decoding.charge_bytes(ByteWork::Decoded, bytes);
        decoding.charge_decoding(DecodingWork::Inflated { from_bytes, bytes });
        let one_decoding = decoding.spent();
        assert_eq!(
            kept, 2,
            "the content and its page text are both kept and handed on"
        );
        assert!(
            spent_on_the_content < one_decoding * 3 / 2,
            "{spent_on_the_content} work units charged, beyond a page of one line, for {one_decoding} a decoding of the content"
        );
    }
}
