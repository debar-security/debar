use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::charged_list::ChargedList;
use crate::context::{LzwStreams, ModuleContext};
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::pdf::document::DocumentBytes;
use crate::pdf::document_flags::DocumentFlags;
use crate::pdf::extraction::{
    Extracted, ExtractedBefore, Extraction, PageText, PageTextBytes, Wanted, dumped,
    page_text_bytes,
};
use crate::pdf::object_dictionary::read_objects;
use crate::pdf::object_streams::FoundObjects;
use crate::pdf::objects::{LeftAtTheCount, Mark, Marks, ObjectTable, find_objects};

pub struct PastTheCount<'o> {
    pub document: DocumentBytes<'o>,
    pub flags: DocumentFlags,
    pub reading: ReadingPastTheCount<'o>,
}

pub struct Before<'t> {
    pub table: &'t ObjectTable,
    pub left_in_the_document: Option<LeftAtTheCount>,
}

pub struct ReadingPastTheCount<'o> {
    left_in_the_document: Option<LeftAtTheCount>,
    marks_before: ChargedList<Marks>,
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

enum Read<T> {
    Whole(T),
    LeftOut,
    WorkIsSpent,
}

impl<'o> PastTheCount<'o> {
    pub fn of(
        document: &DocumentBytes<'o>,
        before: &Before<'_>,
        context: &mut ModuleContext,
    ) -> Option<Self> {
        let work = context.work_beyond_the_reference()?;
        let mut marks_before = ChargedList::within(context.regenerated_reading());
        for object in before.table.objects() {
            if !marks_before.pushed(object.marks) {
                context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
                return None;
            }
        }
        let read_again = document.object().clone().read_again_and_metered_by(work);
        Some(Self {
            document: if context.records_wanted() || context.facts_wanted() {
                document.read_from_the_start_watching_for_an_encrypt_key(read_again)
            } else {
                document.read_beside(read_again)
            },
            flags: DocumentFlags::default(),
            reading: ReadingPastTheCount {
                left_in_the_document: before.left_in_the_document,
                marks_before,
                step: Step::LookAgain { next: 0 },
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

    pub fn one_was_marked_before(&self, mark: Mark) -> bool {
        self.marks_before
            .as_slice()
            .iter()
            .any(|marks| marks.has(mark))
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
            let Some((index, wanted)) = self.next_object(extraction, context)? else {
                return Ok(None);
            };
            if let Some(limit) = context.no_place_beyond_the_reference() {
                context.reached_beyond_the_reference(limit);
                self.step = Step::Ended;
                return Ok(None);
            }
            if let Some(part) = self.part_of_the_object(index, wanted, extraction, context)? {
                return Ok(Some(part));
            }
        }
        Ok(None)
    }

    fn next_object(
        &mut self,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<(usize, Wanted)>, ModuleError> {
        loop {
            match self.step {
                Step::Ended => return Ok(None),
                Step::LookAgain { next } => {
                    let marks = self.marks_before.as_slice().get(next).copied();
                    self.step =
                        marks.map_or(Step::ExtractPastTheCount { next }, |_| Step::LookAgain {
                            next: next.saturating_add(1),
                        });
                    self.read_the_members_left_before(next, extraction, context)?;
                    if self.step != Step::Ended
                        && let Some(marks) = marks
                        && let Some(wanted) = self.wanted_again(next, marks, extraction, context)?
                    {
                        return Ok(Some((next, wanted)));
                    }
                }
                Step::ExtractPastTheCount { next } => {
                    let Some(object) = extraction.table.get(next) else {
                        self.step = Step::Ended;
                        return Ok(None);
                    };
                    self.step = Step::ExtractPastTheCount {
                        next: next.saturating_add(1),
                    };
                    if dumped(object.marks) {
                        return Ok(Some((next, Wanted::EveryPart)));
                    }
                }
            }
        }
    }

    fn wanted_again(
        &mut self,
        index: usize,
        marks: Marks,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Wanted>, ModuleError> {
        let before = ExtractedBefore {
            marks,
            among: self.marks_before.len(),
        };
        let wanted = extraction.wanted_again(index, before);
        let is_extracted = extraction
            .table
            .get(index)
            .is_some_and(|object| dumped(object.marks));
        let is_read_afresh = matches!(
            wanted,
            Some(Wanted::EveryPart | Wanted::EveryPartAtAnotherLength { .. })
        );
        if is_read_afresh || !is_extracted {
            extraction.streams.pass_over_the_one_left_whole_in(index);
        }
        if !is_extracted
            && extraction
                .by_the_format
                .remembered(index)
                .is_some_and(|read| !read.decoded_whole)
        {
            extraction.by_the_format.forget(index, context);
        }
        let read = extraction.document.take_failure();
        Ok(match self.read(read.map_err(ModuleError::from), context)? {
            Read::Whole(()) => wanted,
            Read::LeftOut | Read::WorkIsSpent => None,
        })
    }

    fn read_the_members_left_before(
        &mut self,
        index: usize,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        while let Some(left) = extraction.streams.next_left_at_the_count_before(index) {
            let Some(work) = context.work_beyond_the_reference() else {
                return Ok(());
            };
            let found = extraction.streams.go_on_past_the_count(
                left,
                extraction.document.object(),
                &mut FoundObjects {
                    holder: index,
                    table: extraction.table,
                    flags: extraction.flags,
                    document: extraction.document,
                    work,
                },
            );
            if let Read::WorkIsSpent = self.read(found.map_err(ModuleError::from), context)? {
                return Ok(());
            }
        }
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
        Ok(())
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
            flags,
            ..
        } = extraction;
        let _left_only_where_memory_is_refused = find_objects(*document, from, table);
        if table.len() > self.marks_before.len() {
            table.read_afresh();
            read_objects(*document, table, flags, &mut |_| {});
            self.an_lzw_stream_was_left_encoded = table.lzw_streams_follow(lzw_streams);
        }
        Ok(document.take_failure()?)
    }

    fn part_of_the_object(
        &mut self,
        index: usize,
        wanted: Wanted,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let extracted = extraction.extract(index, wanted, &mut beyond);
        let read_as_the_reference_does = extraction.read_by_the_reference.take();
        context.name_what_was_left_out_of(beyond);
        let extracted = extraction
            .document
            .take_failure()
            .map_err(ModuleError::from)
            .and(extracted);
        let Read::Whole(extracted) = self.read(extracted, context)? else {
            return Ok(None);
        };
        let was_handed_on_before = read_as_the_reference_does
            .zip(extraction.by_the_format.remembered(index))
            .is_some_and(|(read, before)| read.is_what_was_decoded_before(&before));
        if let Some(read) = read_as_the_reference_does
            && wanted != Wanted::ThePageTextAlone
        {
            extraction
                .by_the_format
                .remember_later(index, read, context);
        }
        let Extracted::Part { bytes, page_text } = extracted else {
            return Ok(None);
        };
        let (part_is_new, page_text_is_new) = match wanted {
            Wanted::EveryPart => (true, true),
            Wanted::ThePageTextAlone => (false, true),
            Wanted::EveryPartAtAnotherLength { is_a_content_since } => (
                !was_handed_on_before,
                !was_handed_on_before || is_a_content_since,
            ),
        };
        if page_text_is_new {
            self.page_text = page_text;
        }
        Ok(part_is_new.then(|| found_by_debar_alone(bytes.into())))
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
            Read::Whole(PageTextBytes::Kept(text)) => {
                Some(found_by_debar_alone(PartBytes::Kept(text)))
            }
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
