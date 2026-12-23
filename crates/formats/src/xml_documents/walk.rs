use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::xml::characters::Encoding;
use crate::xml::pushes::{SeenIn, push_of};
use crate::xml::strict::{Attribute, Event, Fault, NumbersOfReferences, StrictReader, Tag};
use crate::xml::text::Asides;
use crate::xml::tolerant::TolerantReader;
use crate::xml_documents::Language;
use crate::xml_documents::content::{
    Content, Declared, content_of, is_left_alone_by_the_reference,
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
}

pub enum Found {
    Run(Run),
    ChunksOfADocument(ChargedList<ObjectWindow>),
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
}

#[derive(Debug, Clone, Copy)]
struct OpenRun {
    kept: Kept,
    from: u64,
    holds_markup: bool,
}

enum Reader<'o> {
    Strict(StrictReader<'o>),
    Tolerant(TolerantReader<'o>),
    Ended,
}

pub struct Walk<'o> {
    language: Language,
    reader: Reader<'o>,
    length: u64,
    levels: Vec<Level>,
    run: Option<OpenRun>,
    waiting: VecDeque<Run>,
    released: VecDeque<Found>,
    last_tag_ended_at: u64,
    chunks: ChargedList<ObjectWindow>,
    memory: BoundedMemory,
    pub encoding: Encoding,
    pub numbers: NumbersOfReferences,
    pub chunks_were_left_out: bool,
    is_broken: bool,
    content_was_sighted: bool,
    content_holds_elements: bool,
}

impl<'o> Walk<'o> {
    pub fn new(language: Language, object: Object<'o>, memory: &BoundedMemory) -> Self {
        let numbers = match language {
            Language::WordAndExcel | Language::Hangul => NumbersOfReferences::MayLackTheirSemicolon,
            Language::DataPackage => NumbersOfReferences::EndInASemicolon,
        };
        Self {
            language,
            length: object.length(),
            reader: Reader::Strict(StrictReader::new(object, numbers)),
            levels: Vec::new(),
            run: None,
            waiting: VecDeque::new(),
            released: VecDeque::new(),
            last_tag_ended_at: 0,
            chunks: ChargedList::within(memory),
            memory: memory.clone(),
            encoding: Encoding::Utf8,
            numbers,
            chunks_were_left_out: false,
            is_broken: false,
            content_was_sighted: false,
            content_holds_elements: false,
        }
    }

    pub const fn left_content_it_may_have_misread(&self) -> bool {
        (self.is_broken && self.content_was_sighted) || self.content_holds_elements
    }

    pub fn next_found(&mut self) -> Result<Option<Found>, InputError> {
        loop {
            if let Some(found) = self.released.pop_front() {
                return Ok(Some(found));
            }
            let language = self.language;
            let mut declared = Declared::default();
            let mut note = |attribute: &Attribute| declared.note(language, attribute);
            match &mut self.reader {
                Reader::Ended => return Ok(None),
                Reader::Strict(reader) => {
                    let event = reader.next_event(&mut note)?;
                    self.encoding = reader.encoding();
                    self.follow_strictly(event, declared)?;
                }
                Reader::Tolerant(reader) => {
                    let event = reader.next_event(&mut note)?;
                    self.follow_tolerantly(event, declared)?;
                }
            }
        }
    }

    fn follow_strictly(&mut self, event: Event, declared: Declared) -> Result<(), InputError> {
        match event {
            Event::Started { tag, empty } => {
                self.an_element_starts_inside_the_content();
                self.end_the_run(&tag);
                let level = self.level_of(&tag, declared)?;
                self.levels.push(level);
                if empty {
                    self.levels.pop();
                }
                self.start_a_run_at(tag.ends_at, self.levels.last().and_then(|level| level.kept));
            }
            Event::Ended(tag) => {
                self.end_the_run(&tag);
                self.levels.pop();
                self.start_a_run_at(tag.ends_at, self.levels.last().and_then(|level| level.kept));
                self.end_a_document_of_chunks(&tag);
            }
            Event::Text => {}
            Event::TextBesideMarkup => self.note_markup(),
            Event::Finished => {
                self.release_what_waits(|_| true);
                self.reader = Reader::Ended;
            }
            Event::Broken(fault) => self.go_on_tolerantly(fault),
        }
        if let Reader::Strict(reader) = &self.reader {
            let push = push_of(reader.position());
            while let Some(run) = self
                .waiting
                .pop_front_if(|run| push_of(run.ends_with_a_tag_at) < push)
            {
                self.released.push_back(Found::Run(run));
            }
        }
        Ok(())
    }

    fn an_element_starts_inside_the_content(&mut self) {
        let Some(kept) = self.levels.last_mut().and_then(|level| level.kept.as_mut()) else {
            return;
        };
        self.content_holds_elements = true;
        if self.language == Language::DataPackage {
            kept.read_by_the_reference = false;
            if let Some(run) = &mut self.run {
                run.kept.read_by_the_reference = false;
            }
        }
    }

    fn level_of(&mut self, tag: &Tag, declared: Declared) -> Result<Level, InputError> {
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
            Reader::Strict(_) | Reader::Tolerant(_) | Reader::Ended => false,
        };
        self.content_was_sighted |= found.is_some();
        if let Some(drawing) = declared.drawing {
            self.content_was_sighted = true;
            self.released.push_back(Found::Run(Run {
                content: Content::Drawing,
                declared,
                read_by_the_reference: false,
                window: drawing,
                holds_markup: false,
                asides: Asides::EndWhereTheyShould,
                ends_with_a_tag_at: tag.ends_at,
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
        })
    }

    fn start_a_run_at(&mut self, from: u64, kept: Option<Kept>) {
        self.last_tag_ended_at = from;
        self.run = kept.map(|kept| OpenRun {
            kept,
            from,
            holds_markup: false,
        });
    }

    fn note_markup(&mut self) {
        if let Some(run) = &mut self.run {
            run.holds_markup = true;
        }
    }

    fn end_the_run(&mut self, tag: &Tag) {
        let Some(open) = self.run.take() else {
            return;
        };
        self.queue(open, tag.at, tag.ends_at);
    }

    fn queue(&mut self, open: OpenRun, ends_at: u64, tag_ends_at: u64) {
        if ends_at <= open.from {
            return;
        }
        let strictly = matches!(self.reader, Reader::Strict(_));
        let window = ObjectWindow {
            offset: open.from,
            length: ends_at.saturating_sub(open.from),
        };
        if open.kept.content == Content::PdfChunk && !self.chunks.pushed(window) {
            self.chunks_were_left_out = true;
        }
        let run = Run {
            content: open.kept.content,
            declared: open.kept.declared,
            read_by_the_reference: open.kept.read_by_the_reference && strictly,
            window,
            holds_markup: open.holds_markup,
            asides: if strictly {
                Asides::EndWhereTheyShould
            } else {
                Asides::EndAtTheNextTag
            },
            ends_with_a_tag_at: tag_ends_at.saturating_sub(1),
        };
        if strictly {
            self.waiting.push_back(run);
        } else {
            self.released.push_back(Found::Run(run));
        }
    }

    fn end_a_document_of_chunks(&mut self, tag: &Tag) {
        if self.language != Language::DataPackage || !tag.name.local.is_in_any_case(b"document") {
            return;
        }
        let chunks = std::mem::replace(&mut self.chunks, ChargedList::within(&self.memory));
        if chunks.len() > 1 {
            self.released.push_back(Found::ChunksOfADocument(chunks));
        }
    }

    fn release_what_waits(&mut self, was_handed_on: impl Fn(&Run) -> bool) {
        while let Some(mut run) = self.waiting.pop_front() {
            run.read_by_the_reference &= was_handed_on(&run);
            self.released.push_back(Found::Run(run));
        }
    }

    fn go_on_tolerantly(&mut self, fault: Fault) {
        self.is_broken = true;
        let last_byte = self.length.saturating_sub(1);
        self.release_what_waits(|run| match fault.seen_in {
            SeenIn::Push(push) => push_of(run.ends_with_a_tag_at) < push,
            SeenIn::TheEnd => run.ends_with_a_tag_at < last_byte,
        });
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
                self.content_was_sighted |= found.is_some();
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
