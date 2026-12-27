use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::charged_list::ChargedList;
use crate::context::{LzwStreams, ModuleContext};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::pdf::document::DocumentBytes;
use crate::pdf::extracted_as::{ExtractedAs, KeptExtractedAs, PartOfAnObject};
use crate::pdf::extraction::{
    Extracted, Extraction, PageText, PageTextBytes, Wanted, page_text_bytes,
};
use crate::pdf::object_dictionary::read_objects;
use crate::pdf::object_streams::StreamLeftAtTheCount;
use crate::pdf::objects::{LeftAtTheCount, Mark, Marks, ObjectTable, find_objects};
use crate::pdf::objects_by_the_format::ReadLater;

pub struct PastTheCount<'o> {
    pub document: DocumentBytes<'o>,
    pub reading: ReadingPastTheCount<'o>,
}

pub struct Before<'t> {
    pub table: &'t ObjectTable,
    pub left_in_the_document: Option<LeftAtTheCount>,
    pub extracted: ExtractedAtTheCount,
}

pub struct ExtractedAtTheCount {
    first: usize,
    each: ChargedList<KeptExtractedAs>,
    one_had_no_room: bool,
}

impl ExtractedAtTheCount {
    pub fn from(first: usize, memory: &BoundedMemory) -> Self {
        Self {
            first,
            each: ChargedList::within(memory),
            one_had_no_room: false,
        }
    }

    pub fn keep(&mut self, extracted_as: &ExtractedAs, work: &WorkMeter) {
        self.one_had_no_room = self.one_had_no_room || !self.each.pushed(extracted_as.kept(work));
    }

    fn of(&self, index: usize) -> Option<KeptExtractedAs> {
        let place = index.checked_sub(self.first)?;
        self.each.as_slice().get(place).copied()
    }
}

pub struct ReadingPastTheCount<'o> {
    left_in_the_document: Option<LeftAtTheCount>,
    extracted_before: ExtractedAtTheCount,
    marked_before: Marks,
    step: Step,
    page_text: PageText<'o>,
    an_lzw_stream_was_left_encoded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    LookAgain { next: usize },
    ExtractPastTheCount { next: usize },
    Ended,
}

struct ToExtract {
    index: usize,
    extracted_as: ExtractedAs,
    wanted: Wanted,
    before: Option<KeptExtractedAs>,
}

enum Read<T> {
    Whole(T),
    LeftOut,
    WorkIsSpent,
}

impl<'o> PastTheCount<'o> {
    pub fn of(
        document: &DocumentBytes<'o>,
        before: Before<'_>,
        context: &mut ModuleContext,
    ) -> Option<Self> {
        let work = context.work_beyond_the_reference()?;
        if before.extracted.one_had_no_room {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
            return None;
        }
        let read_again = document.object().clone().read_again_and_metered_by(work);
        Some(Self {
            document: if context.records_wanted() || context.facts_wanted() {
                document.read_from_the_start_watching_for_an_encrypt_key(read_again)
            } else {
                document.read_beside(read_again)
            },
            reading: ReadingPastTheCount {
                left_in_the_document: before.left_in_the_document,
                marked_before: before
                    .table
                    .objects()
                    .iter()
                    .fold(Marks::default(), |all, object| {
                        all.joined_with(object.marks)
                    }),
                step: Step::LookAgain {
                    next: before.extracted.first,
                },
                extracted_before: before.extracted,
                page_text: PageText::NotWanted,
                an_lzw_stream_was_left_encoded: false,
            },
        })
    }
}

impl<'o> ReadingPastTheCount<'o> {
    pub const fn left_an_lzw_stream_encoded(&self) -> bool {
        self.an_lzw_stream_was_left_encoded
    }

    pub const fn one_was_marked_before(&self, mark: Mark) -> bool {
        self.marked_before.has(mark)
    }

    pub fn next_part(
        &mut self,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        while !context.scan_stopped() {
            let page_text = std::mem::replace(&mut self.page_text, PageText::NotWanted);
            if matches!(page_text, PageText::Wanted(_)) {
                if let Some(part) = self.part_of_the_page_text(page_text, context)? {
                    return Ok(Some(part));
                }
                continue;
            }
            let Some(to_extract) = self.next_object(extraction, context)? else {
                return Ok(None);
            };
            if let Some(limit) = context.no_place_beyond_the_reference() {
                context.reached_beyond_the_reference(limit);
                self.step = Step::Ended;
                return Ok(None);
            }
            if let Some(part) = self.part_of_the_object(&to_extract, extraction, context)? {
                return Ok(Some(part));
            }
        }
        Ok(None)
    }

    fn next_object(
        &mut self,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ToExtract>, ModuleError> {
        loop {
            match self.step {
                Step::Ended => return Ok(None),
                Step::LookAgain { next } => {
                    let Some(before) = self.extracted_before.of(next) else {
                        self.step = Step::ExtractPastTheCount { next };
                        continue;
                    };
                    self.step = Step::LookAgain {
                        next: next.saturating_add(1),
                    };
                    let again = self.extracted_again(next, before, extraction, context)?;
                    if again.is_some() {
                        return Ok(again);
                    }
                }
                Step::ExtractPastTheCount { next } => {
                    if next >= extraction.table.len() {
                        self.step = Step::Ended;
                        return Ok(None);
                    }
                    self.step = Step::ExtractPastTheCount {
                        next: next.saturating_add(1),
                    };
                    let extracted_as = extraction.at_its_turn(next);
                    if extracted_as.part != PartOfAnObject::Nothing {
                        return Ok(Some(ToExtract {
                            index: next,
                            extracted_as,
                            wanted: Wanted::EveryPart,
                            before: None,
                        }));
                    }
                }
            }
        }
    }

    fn extracted_again(
        &mut self,
        index: usize,
        before: KeptExtractedAs,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ToExtract>, ModuleError> {
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(None);
        };
        let extracted_as = extraction.at_its_turn(index);
        let read = extraction.document.take_failure();
        let Read::Whole(()) = self.read(read.map_err(ModuleError::from), context)? else {
            extraction.streams.pass_over_the_one_left_in(index);
            return Ok(None);
        };
        let now = extracted_as.kept(&work);
        if now == before {
            self.read_the_members_left_in(index, extraction, context)?;
            return Ok(None);
        }
        let wanted = if now.is_of_the_same_part(&before) {
            self.read_the_members_left_in(index, extraction, context)?;
            Wanted::ThePageTextAlone
        } else {
            extraction.streams.pass_over_the_one_left_in(index);
            Wanted::EveryPart
        };
        let is_extracted = extracted_as.part != PartOfAnObject::Nothing
            && (wanted == Wanted::EveryPart || extracted_as.is_a_content);
        if !is_extracted {
            let read_later = ReadLater {
                by_the_reference: extraction
                    .by_the_format
                    .first_read(index)
                    .filter(|_| wanted == Wanted::ThePageTextAlone),
                was_a_content: before.is_a_content,
            };
            extraction
                .by_the_format
                .is_read_later(index, read_later, context);
        }
        Ok(is_extracted.then_some(ToExtract {
            index,
            extracted_as,
            wanted,
            before: Some(before),
        }))
    }

    fn read_the_members_left_in(
        &mut self,
        index: usize,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        match extraction.streams.left_at_the_count_in(index) {
            Some(left) => self.go_on_with_the_members(left, extraction, context),
            None => Ok(()),
        }
    }

    fn go_on_with_the_members(
        &mut self,
        left: StreamLeftAtTheCount,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let Some(work) = context.work_beyond_the_reference() else {
            return Ok(());
        };
        let found = extraction.streams.go_on_past_the_count(
            left,
            extraction.document.object(),
            extraction.table,
            extraction.signs,
            work,
        );
        self.read(found.map_err(ModuleError::from), context)?;
        Ok(())
    }

    pub fn find_the_objects(
        &mut self,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(());
        };
        let work = beyond.work();
        extraction
            .streams
            .meter_later_readings_by(&work, beyond.regenerated_reading());
        extraction.table.goes_on_past_the_count();
        let found = self
            .find_the_objects_of_the_document(beyond.content_switches().lzw_streams, extraction);
        if let Read::WorkIsSpent = self.read(found, context)? {
            return Ok(());
        }
        if extraction.streams.one_left_at_the_count_had_no_room() {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
        }
        match extraction
            .streams
            .left_at_the_count_before(self.extracted_before.first)
        {
            Some(left) => self.go_on_with_the_members(left, extraction, context),
            None => Ok(()),
        }
    }

    fn find_the_objects_of_the_document(
        &mut self,
        lzw_streams: LzwStreams,
        extraction: &mut Extraction<'_, 'o>,
    ) -> Result<(), ModuleError> {
        let Some(LeftAtTheCount { from }) = self.left_in_the_document else {
            return Ok(());
        };
        let Extraction {
            document,
            table,
            signs,
            ..
        } = extraction;
        let before = table.len();
        let _left_only_where_memory_is_refused = find_objects(*document, from, table);
        if table.len() > before {
            table.read_afresh();
            read_objects(*document, table, signs, &mut |_| {});
            self.an_lzw_stream_was_left_encoded = table.lzw_streams_follow(lzw_streams);
        }
        Ok(document.take_failure()?)
    }

    fn part_of_the_object(
        &mut self,
        to_extract: &ToExtract,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let ToExtract {
            index,
            extracted_as,
            wanted,
            before,
        } = to_extract;
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let extracted = extraction.extract(*index, extracted_as, *wanted, &mut beyond);
        let by_the_reference = extraction.read_by_the_reference.take();
        context.name_what_was_left_out_of(beyond);
        let extracted = extraction
            .document
            .take_failure()
            .map_err(ModuleError::from)
            .and(extracted);
        let was_given_before = by_the_reference
            .zip(before.and_then(|_| extraction.by_the_format.first_read(*index)))
            .is_some_and(|(now, before)| now.gives_what_was_given_before(&before));
        let was_a_content = before.is_some_and(|before| before.is_a_content);
        if *wanted == Wanted::EveryPart && (by_the_reference.is_some() || before.is_some()) {
            let read_later = ReadLater {
                by_the_reference,
                was_a_content,
            };
            extraction
                .by_the_format
                .is_read_later(*index, read_later, context);
        }
        let Read::Whole(Extracted::Part { bytes, page_text }) = self.read(extracted, context)?
        else {
            return Ok(None);
        };
        let the_part_is_new = *wanted == Wanted::EveryPart && !was_given_before;
        if the_part_is_new || !was_a_content {
            self.page_text = page_text;
        }
        Ok(the_part_is_new.then(|| found_by_debar_alone(bytes)))
    }

    fn part_of_the_page_text(
        &mut self,
        page_text: PageText<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            return Ok(None);
        }
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let bytes = page_text_bytes(page_text, &mut beyond);
        context.name_what_was_left_out_of(beyond);
        Ok(match self.read(bytes, context)? {
            Read::Whole(PageTextBytes::Kept(bytes)) => Some(found_by_debar_alone(bytes)),
            Read::Whole(PageTextBytes::NotWanted | PageTextBytes::Refused)
            | Read::LeftOut
            | Read::WorkIsSpent => None,
        })
    }

    fn read<T>(
        &mut self,
        read: Result<T, ModuleError>,
        context: &mut ModuleContext,
    ) -> Result<Read<T>, ModuleError> {
        let work_is_spent = matches!(read, Err(ModuleError::Input(InputError::WorkSpent)));
        let read = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?;
        if work_is_spent {
            self.step = Step::Ended;
            return Ok(Read::WorkIsSpent);
        }
        Ok(read.map_or(Read::LeftOut, Read::Whole))
    }
}

const fn found_by_debar_alone(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    }
}
