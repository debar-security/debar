use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::memory_held::{MemoryHeld, bytes_of, half_of};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::xml::characters::Encoding;
use crate::xml::pushes::{
    SeenIn, open_character_data_seen_in, open_text_seen_in, push_of, text_after_a_tag_seen_in,
};
use crate::xml::strict::{
    Attribute, Construct, Event, Fault, NumbersOfReferences, StrictReader, Tag,
};
use crate::xml::text::Asides;
use crate::xml::tolerant::TolerantReader;
use crate::xml::transcoded::Transcoded;
use crate::xml_documents::Language;
use crate::xml_documents::content::{
    Content, ContentOfAnAttribute, Declared, content_of, is_left_alone_by_the_reference,
    is_the_root_of,
};

const MOST_ELEMENTS_ABOVE_ONE_THE_REFERENCE_READS: usize = 19;

#[derive(Debug, Clone, Copy)]
pub struct Run {
    pub content: Content,
    pub declared: Declared,
    pub read_by_the_reference: bool,
    pub window: ObjectWindow,
    pub holds_markup: bool,
    pub asides: Asides,
    ends_with_a_tag_at: u64,
    handed_on_in: HandedOnIn,
    texts_that_ended: TextsThatEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandedOnIn {
    Push(u64),
    ThePushOfWhatFollows { starts_at: u64 },
    TheEnd,
}

impl HandedOnIn {
    fn is_before(self, push: u64) -> bool {
        matches!(self, Self::Push(own) if own < push)
    }
}

pub enum Found {
    Run(Run),
    ChunksOfADocument(ChargedList<ObjectWindow>),
}

enum Released {
    Found(Found),
    TheAttributesOf(TagWithContent),
}

#[derive(Debug, Clone, Copy)]
struct TagWithContent {
    declared: Declared,
    ends_at: u64,
}

struct AttributesWithContent {
    listed: ChargedList<ContentOfAnAttribute>,
    handed_on: usize,
}

impl AttributesWithContent {
    fn within(memory: &BoundedMemory) -> Self {
        Self {
            listed: ChargedList::within(memory),
            handed_on: 0,
        }
    }

    fn next_of(&mut self, tag: TagWithContent) -> Option<Run> {
        let attribute = self.listed.as_slice().get(self.handed_on)?;
        self.handed_on = self.handed_on.saturating_add(1);
        Some(Run {
            content: attribute.content,
            declared: tag.declared,
            read_by_the_reference: false,
            window: attribute.window,
            holds_markup: false,
            asides: Asides::EndWhereTheyShould,
            ends_with_a_tag_at: tag.ends_at,
            handed_on_in: HandedOnIn::TheEnd,
            texts_that_ended: TextsThatEnded::default(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Kept {
    content: Content,
    declared: Declared,
    read_by_the_reference: bool,
}

#[derive(Debug, Clone, Copy)]
struct Level {
    kept: Option<Kept>,
    left_alone: bool,
    starts_with_a_tag_at: u64,
}

#[derive(Debug, Clone, Copy)]
struct OpenRun {
    kept: Kept,
    from: u64,
    holds_markup: bool,
    texts_that_ended: TextsThatEnded,
}

#[derive(Debug, Clone, Copy)]
struct TextsEnded {
    before: u64,
    seen_in: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct TextsThatEnded {
    in_the_last_push: Option<TextsEnded>,
    in_an_earlier_push: Option<TextsEnded>,
}

impl TextsThatEnded {
    fn note(&mut self, ended: TextsEnded) {
        if self
            .in_the_last_push
            .is_some_and(|last| last.seen_in < ended.seen_in)
        {
            self.in_an_earlier_push = self.in_the_last_push;
        }
        self.in_the_last_push = Some(ended);
    }

    fn seen_before(self, push: u64) -> Option<TextsEnded> {
        [self.in_the_last_push, self.in_an_earlier_push]
            .into_iter()
            .flatten()
            .find(|ended| ended.seen_in < push)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Root {
    NotRead,
    OfThisLanguage,
    OfAnother,
}

enum Reader<'o> {
    Strict(StrictReader<'o>),
    Tolerant(TolerantReader<'o>),
    Ended,
    EndedForWantOfRoom,
}

const fn numbers_of(language: Language) -> NumbersOfReferences {
    match language {
        Language::WordAndExcel | Language::Hangul => NumbersOfReferences::MayLackTheirSemicolon,
        Language::DataPackage => NumbersOfReferences::EndInASemicolon,
    }
}

pub struct Walk<'o> {
    language: Language,
    reader: Reader<'o>,
    length: u64,
    levels: Vec<Level>,
    run: Option<OpenRun>,
    waiting: VecDeque<Run>,
    released: VecDeque<Released>,
    last_tag_ended_at: u64,
    chunks: ChargedList<ObjectWindow>,
    memory: BoundedMemory,
    held: MemoryHeld,
    pub encoding: Encoding,
    pub numbers: NumbersOfReferences,
    pub some_were_left_out: bool,
    attributes: AttributesWithContent,
    the_reference_gave_up: bool,
    root: Root,
    may_have_misread: bool,
}

impl<'o> Walk<'o> {
    pub fn new(language: Language, object: &Object<'o>, memory: &BoundedMemory) -> Self {
        let reader = StrictReader::new(object.clone(), numbers_of(language));
        Self::reading_with(reader, language, object.length(), memory)
    }

    pub fn of_a_transcoded_document(
        language: Language,
        object: Object<'o>,
        transcoded: Transcoded,
        memory: &BoundedMemory,
    ) -> Self {
        let length = object.length();
        let reader = StrictReader::after_the_declaration(object, transcoded, numbers_of(language));
        Self::reading_with(reader, language, length, memory)
    }

    fn reading_with(
        reader: StrictReader<'o>,
        language: Language,
        length: u64,
        memory: &BoundedMemory,
    ) -> Self {
        let lists = half_of(memory);
        Self {
            language,
            length,
            reader: Reader::Strict(reader),
            levels: Vec::new(),
            run: None,
            waiting: VecDeque::new(),
            released: VecDeque::new(),
            last_tag_ended_at: 0,
            chunks: ChargedList::within(&lists),
            held: MemoryHeld::within(memory),
            encoding: Encoding::Utf8,
            numbers: numbers_of(language),
            some_were_left_out: false,
            attributes: AttributesWithContent::within(&lists),
            memory: lists,
            the_reference_gave_up: false,
            root: Root::NotRead,
            may_have_misread: false,
        }
    }

    pub const fn was_cut_short_for_want_of_room(&self) -> bool {
        matches!(self.reader, Reader::EndedForWantOfRoom)
    }

    pub const fn left_content_it_may_have_misread(&self) -> bool {
        self.is_a_document() && self.may_have_misread
    }

    pub const fn is_a_document(&self) -> bool {
        !matches!(self.root, Root::OfAnother)
    }

    pub fn next_found(&mut self) -> Result<Option<Found>, InputError> {
        loop {
            if let Some(found) = self.next_released() {
                return Ok(Some(found));
            }
            let language = self.language;
            let mut declared = Declared::default();
            let (attributes, some_were_left_out) =
                (&mut self.attributes.listed, &mut self.some_were_left_out);
            let mut note = |attribute: &Attribute| {
                if let Some(content) = declared.note(language, attribute) {
                    *some_were_left_out |= !attributes.pushed(content);
                }
            };
            match &mut self.reader {
                Reader::Ended | Reader::EndedForWantOfRoom => return Ok(None),
                Reader::Strict(reader) => {
                    let event = reader.next_event(&mut note)?;
                    self.encoding = reader.encoding();
                    self.may_have_misread |= reader.an_entity_may_hold_elements()
                        || reader.a_prefix_may_mean_another_address();
                    let outgrown = reader.outgrew_the_reference();
                    let is_read_by_the_reference = reader.is_read_by_the_reference();
                    if let Some(fault) = outgrown {
                        self.the_reference_stops_at(fault);
                    }
                    self.the_reference_gave_up |= !is_read_by_the_reference;
                    self.follow_strictly(event, declared)?;
                }
                Reader::Tolerant(reader) => {
                    let event = reader.next_event(&mut note)?;
                    self.follow_tolerantly(event, declared)?;
                }
            }
            if !self.held.is_now(self.bytes_held()) {
                self.end_for_want_of_room();
            }
        }
    }

    fn next_released(&mut self) -> Option<Found> {
        loop {
            let tag = match self.released.pop_front()? {
                Released::Found(found) => return Some(found),
                Released::TheAttributesOf(tag) => tag,
            };
            if let Some(run) = self.attributes.next_of(tag) {
                self.released.push_front(Released::TheAttributesOf(tag));
                return Some(Found::Run(run));
            }
            self.attributes = AttributesWithContent::within(&self.memory);
        }
    }

    fn release(&mut self, run: Run) {
        self.released.push_back(Released::Found(Found::Run(run)));
    }

    fn bytes_held(&self) -> usize {
        let reader = match &self.reader {
            Reader::Strict(reader) => reader.bytes_held(),
            Reader::Tolerant(reader) => reader.bytes_held(),
            Reader::Ended | Reader::EndedForWantOfRoom => 0,
        };
        reader
            .saturating_add(bytes_of::<Level>(self.levels.capacity()))
            .saturating_add(bytes_of::<Run>(self.waiting.capacity()))
            .saturating_add(bytes_of::<Released>(self.released.capacity()))
    }

    fn end_for_want_of_room(&mut self) {
        self.reader = Reader::EndedForWantOfRoom;
        self.levels = Vec::new();
        for run in std::mem::take(&mut self.waiting) {
            self.release(run);
        }
    }

    fn follow_strictly(&mut self, event: Event, declared: Declared) -> Result<(), InputError> {
        self.note_what_follows_the_last(&event);
        match event {
            Event::Started { tag, empty } if self.is_inside_a_chunk() => {
                self.may_have_misread = true;
                self.note_markup();
                let level = self.level_of(&tag, declared)?;
                if level.kept.is_some() {
                    if let Some(open) = self.run.take() {
                        self.queue(open, tag.ends_at, tag.ends_at);
                    }
                    self.start_a_run_at(tag.ends_at, level.kept.filter(|_| !empty));
                }
                if !empty {
                    self.levels.push(level);
                }
            }
            Event::Ended(_)
                if self.is_inside_a_chunk()
                    && self.levels.last().is_some_and(|level| level.kept.is_none()) =>
            {
                self.levels.pop();
            }
            Event::Started { tag, empty } => {
                self.an_element_starts_inside_the_content();
                self.end_the_run(&tag);
                let level = self.level_of(&tag, declared)?;
                self.levels.push(level);
                if empty {
                    self.start_a_run_at(tag.ends_at, level.kept);
                    self.end_the_run(&Tag {
                        at: tag.ends_at,
                        ..tag
                    });
                    self.the_last_waits_for_what_follows(&tag);
                    self.levels.pop();
                }
                self.start_a_run_at(tag.ends_at, self.levels.last().and_then(|level| level.kept));
            }
            Event::Ended(tag) => {
                self.end_the_run(&tag);
                self.the_last_waits_for_what_follows(&tag);
                self.levels.pop();
                self.start_a_run_at(tag.ends_at, self.levels.last().and_then(|level| level.kept));
                self.end_a_document_of_chunks(&tag);
            }
            Event::Text => {}
            Event::TextBesideMarkup => self.note_markup(),
            Event::Finished => {
                while let Some(run) = self.waiting.pop_front() {
                    self.release(run);
                }
                self.reader = Reader::Ended;
            }
            Event::Broken(fault) => self.go_on_tolerantly(fault),
        }
        if let Reader::Strict(reader) = &self.reader {
            let push = push_of(reader.position());
            while let Some(run) = self
                .waiting
                .pop_front_if(|run| run.handed_on_in.is_before(push))
            {
                self.release(run);
            }
        }
        Ok(())
    }

    fn the_last_waits_for_what_follows(&mut self, end: &Tag) {
        let Some(started_at) = self.levels.last().map(|level| level.starts_with_a_tag_at) else {
            return;
        };
        if let Some(run) = self.waiting.back_mut()
            && run.window.offset == started_at.saturating_add(1)
            && run.window.offset.saturating_add(run.window.length) == end.at
            && run.handed_on_in == HandedOnIn::Push(push_of(started_at))
        {
            run.handed_on_in = HandedOnIn::ThePushOfWhatFollows {
                starts_at: end.ends_at,
            };
        }
    }

    fn note_what_follows_the_last(&mut self, event: &Event) {
        let Reader::Strict(reader) = &self.reader else {
            return;
        };
        let Some(run) = self.waiting.back_mut() else {
            return;
        };
        let HandedOnIn::ThePushOfWhatFollows { starts_at } = run.handed_on_in else {
            if let Event::Broken(fault) = event
                && self.language == Language::DataPackage
                && fault.seen_in == SeenIn::TheEnd
                && run.ends_with_a_tag_at == self.last_tag_ended_at
            {
                run.handed_on_in = HandedOnIn::TheEnd;
            }
            return;
        };
        let last_seen = push_of(starts_at.saturating_sub(1));
        run.handed_on_in = match event {
            Event::Started { tag, .. } => HandedOnIn::Push(push_of(tag.ends_at.saturating_sub(1))),
            Event::Ended(tag) => {
                let push = push_of(tag.ends_at.saturating_sub(1));
                if self.levels.len() == 1 && push == last_seen {
                    HandedOnIn::TheEnd
                } else {
                    HandedOnIn::Push(push)
                }
            }
            Event::Text | Event::TextBesideMarkup => {
                text_after_a_tag_seen_in(starts_at, reader.position(), self.length)
                    .map_or(HandedOnIn::TheEnd, HandedOnIn::Push)
            }
            Event::Broken(fault) if fault.is_in_a_text() => {
                match open_text_seen_in(starts_at, self.length) {
                    Some(push) if SeenIn::Push(push) < fault.seen_in => HandedOnIn::Push(push),
                    _ => HandedOnIn::TheEnd,
                }
            }
            Event::Finished | Event::Broken(_) => HandedOnIn::TheEnd,
        };
    }

    fn is_inside_a_chunk(&self) -> bool {
        self.language == Language::DataPackage && self.run.is_some()
    }

    fn an_element_starts_inside_the_content(&mut self) {
        self.may_have_misread |= self.levels.last().is_some_and(|level| level.kept.is_some());
    }

    fn level_of(&mut self, tag: &Tag, mut declared: Declared) -> Result<Level, InputError> {
        if self.root == Root::NotRead {
            let strictly = matches!(self.reader, Reader::Strict(_));
            self.root = match (is_the_root_of(self.language, &tag.name), strictly) {
                (true, _) => Root::OfThisLanguage,
                (false, true) => Root::OfAnother,
                (false, false) if tag.name.local.is_in_any_case(b"html") => Root::OfAnother,
                (false, false) => Root::NotRead,
            };
        }
        match &self.reader {
            Reader::Strict(reader) => {
                declared.settle(|prefix| reader.the_reference_reads_attributes_of(prefix))?;
            }
            Reader::Tolerant(_) | Reader::Ended | Reader::EndedForWantOfRoom => {
                declared.settle(|_| Ok::<_, InputError>(true))?;
            }
        }
        let above = self.levels.last();
        let mut left_alone = above.is_some_and(|above| above.left_alone)
            || self.levels.len() > MOST_ELEMENTS_ABOVE_ONE_THE_REFERENCE_READS;
        if self.language == Language::DataPackage {
            left_alone = false;
        }
        let found = content_of(self.language, &tag.name, &declared);
        let left_alone_by_name = is_left_alone_by_the_reference(self.language, &tag.name);
        let is_declared = match &self.reader {
            Reader::Strict(reader) if found.is_some() || left_alone_by_name => {
                reader.is_declared(&tag.name)?
            }
            Reader::Strict(_)
            | Reader::Tolerant(_)
            | Reader::Ended
            | Reader::EndedForWantOfRoom => false,
        };
        if !self.attributes.listed.is_empty() {
            self.released
                .push_back(Released::TheAttributesOf(TagWithContent {
                    declared,
                    ends_at: tag.ends_at,
                }));
        }
        Ok(Level {
            kept: found.map(|found| Kept {
                content: found.content,
                declared,
                read_by_the_reference: found.spelled_as_the_reference_reads_it
                    && is_declared
                    && !left_alone,
            }),
            left_alone: left_alone || (left_alone_by_name && is_declared),
            starts_with_a_tag_at: tag.ends_at.saturating_sub(1),
        })
    }

    fn start_a_run_at(&mut self, from: u64, kept: Option<Kept>) {
        self.last_tag_ended_at = from;
        self.run = kept.map(|kept| OpenRun {
            kept,
            from,
            holds_markup: false,
            texts_that_ended: TextsThatEnded::default(),
        });
    }

    fn note_markup(&mut self) {
        let Reader::Strict(reader) = &self.reader else {
            return;
        };
        let before = reader.position();
        if let Some(run) = &mut self.run {
            run.holds_markup = true;
            run.texts_that_ended.note(TextsEnded {
                before,
                seen_in: push_of(before.saturating_sub(1)),
            });
        }
    }

    fn release_the_texts_that_ended_before(&mut self, push: u64, run: &Run) {
        let Some(ended) = run.texts_that_ended.seen_before(push) else {
            return;
        };
        let length = ended.before.saturating_sub(run.window.offset);
        if self.language == Language::DataPackage || !run.read_by_the_reference || length == 0 {
            return;
        }
        self.release(Run {
            window: ObjectWindow {
                offset: run.window.offset,
                length,
            },
            holds_markup: true,
            ..*run
        });
    }

    fn what_ends_at(&self, fault: Fault) -> Option<Run> {
        let mut open = self.run?;
        if fault.construct == Construct::CharacterData {
            open.texts_that_ended.note(TextsEnded {
                before: fault.construct_at,
                seen_in: open_character_data_seen_in(fault.construct_at),
            });
        }
        Some(self.run_from(open, fault.construct_at, fault.construct_at))
    }

    fn end_the_run(&mut self, tag: &Tag) {
        let Some(open) = self.run.take() else {
            return;
        };
        self.queue(open, tag.at, tag.ends_at);
    }

    fn queue(&mut self, open: OpenRun, ends_at: u64, tag_ends_at: u64) {
        let run = self.run_from(open, ends_at, tag_ends_at);
        let holds_nothing = run.window.length == 0;
        if holds_nothing && !(run.content == Content::PdfChunk && run.read_by_the_reference) {
            return;
        }
        if run.content == Content::PdfChunk && !holds_nothing && !self.chunks.pushed(run.window) {
            self.some_were_left_out = true;
        }
        if matches!(self.reader, Reader::Strict(_)) && !self.the_reference_gave_up {
            self.waiting.push_back(run);
        } else {
            self.release(run);
        }
    }

    fn run_from(&self, open: OpenRun, ends_at: u64, tag_ends_at: u64) -> Run {
        let strictly = matches!(self.reader, Reader::Strict(_));
        Run {
            content: open.kept.content,
            declared: open.kept.declared,
            read_by_the_reference: open.kept.read_by_the_reference
                && strictly
                && !self.the_reference_gave_up,
            window: ObjectWindow {
                offset: open.from,
                length: ends_at.saturating_sub(open.from),
            },
            holds_markup: open.holds_markup,
            asides: if strictly {
                Asides::EndWhereTheyShould
            } else {
                Asides::EndAtTheNextTag
            },
            ends_with_a_tag_at: tag_ends_at,
            handed_on_in: HandedOnIn::Push(push_of(tag_ends_at.saturating_sub(1))),
            texts_that_ended: open.texts_that_ended,
        }
    }

    fn end_a_document_of_chunks(&mut self, tag: &Tag) {
        if self.language != Language::DataPackage || !tag.name.local.is_in_any_case(b"document") {
            return;
        }
        let chunks = std::mem::replace(&mut self.chunks, ChargedList::within(&self.memory));
        if chunks.len() > 1 {
            self.released
                .push_back(Released::Found(Found::ChunksOfADocument(chunks)));
        }
    }

    fn release_what_waits_at_the_fault_in(&mut self, push: u64) {
        while let Some(mut run) = self.waiting.pop_front() {
            if !run.handed_on_in.is_before(push) {
                self.release_the_texts_that_ended_before(push, &run);
                run.read_by_the_reference = false;
            }
            self.release(run);
        }
    }

    fn the_reference_stops_at(&mut self, fault: Fault) {
        if self.the_reference_gave_up {
            return;
        }
        let push = if fault.seen_in == SeenIn::TheEnd && self.language == Language::DataPackage {
            u64::MAX
        } else {
            fault.seen_in.push_of_a_document_of(self.length)
        };
        self.release_what_waits_at_the_fault_in(push);
        if let Some(run) = self.what_ends_at(fault) {
            self.release_the_texts_that_ended_before(push, &run);
        }
        self.the_reference_gave_up = true;
    }

    fn go_on_tolerantly(&mut self, fault: Fault) {
        self.may_have_misread = true;
        if self.root == Root::NotRead
            && fault.construct_at == 0
            && fault.construct == Construct::Text
        {
            self.root = Root::OfAnother;
        }
        self.the_reference_stops_at(fault);
        if let Reader::Strict(reader) = std::mem::replace(&mut self.reader, Reader::Ended) {
            self.reader = Reader::Tolerant(TolerantReader::going_on_from(
                fault.construct_at,
                reader.into_bytes(),
            ));
        }
        self.levels.clear();
    }

    fn follow_tolerantly(&mut self, event: Event, declared: Declared) -> Result<(), InputError> {
        match event {
            Event::Started { tag, .. } => {
                self.end_the_run(&tag);
                let kept = self.level_of(&tag, declared)?.kept;
                self.start_a_run_at(tag.ends_at, kept);
            }
            Event::Ended(tag) => {
                let found = content_of(self.language, &tag.name, &declared);
                if self.run.is_none()
                    && let Some(found) = found
                {
                    self.run = Some(OpenRun {
                        kept: Kept {
                            content: found.content,
                            declared,
                            read_by_the_reference: false,
                        },
                        from: self.last_tag_ended_at,
                        holds_markup: true,
                        texts_that_ended: TextsThatEnded::default(),
                    });
                }
                self.end_the_run(&tag);
                self.start_a_run_at(tag.ends_at, None);
                self.end_a_document_of_chunks(&tag);
            }
            Event::Finished | Event::Broken(_) => {
                if let Some(open) = self.run.take() {
                    self.queue(open, self.length, self.length);
                }
                self.reader = Reader::Ended;
            }
            Event::Text => {}
            Event::TextBesideMarkup => self.note_markup(),
        }
        Ok(())
    }
}
