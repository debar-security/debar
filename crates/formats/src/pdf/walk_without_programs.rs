use crate::charged_list::ChargedList;
use crate::context::{ModuleContext, PartOutcome};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes};
use crate::pdf::document::DocumentBytes;
use crate::pdf::document_flags::DocumentFlags;
use crate::pdf::extraction::{
    BytesDecided, Extracted, Extraction, ObjectDecided, PageText, PageTextBytes, Wanted,
};
use crate::pdf::object_dictionary::read_objects;
use crate::pdf::objects::{Home, ObjectTable};
use crate::pdf::objects_by_the_format::RememberedReadings;
use crate::pdf::parts_of_debar_alone::{
    ReadAlone, found_by_debar_alone, page_text_alone, read_alone,
};
use crate::pdf::reading_by_the_format::is_read_by_the_format_too;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HandedOn {
    bytes: BytesDecided,
    page_text: bool,
}

#[derive(Debug, Clone, Copy)]
struct MembersFound {
    holder: usize,
    stream: u32,
    first: usize,
    count: usize,
}

pub struct WalkWithPrograms {
    handed_on: ChargedList<HandedOn>,
    members: ChargedList<MembersFound>,
    had_no_room: bool,
    another_key_was_used: bool,
}

impl WalkWithPrograms {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            handed_on: ChargedList::within(memory),
            members: ChargedList::within(memory),
            had_no_room: false,
            another_key_was_used: false,
        }
    }

    pub fn hands_on(&mut self, decided: &ObjectDecided, the_key_is_as_read: bool) {
        self.another_key_was_used |= !the_key_is_as_read;
        self.had_no_room |= !self.handed_on.pushed(HandedOn {
            bytes: decided.bytes(),
            page_text: decided.is_marked_for_page_text(),
        });
    }

    pub fn decides_on_its_page_text(&mut self, is_wanted: bool) {
        if let Some(last) = self.handed_on.last_mut() {
            last.page_text = is_wanted;
        }
    }

    pub fn found_members(&mut self, holder: usize, stream: u32, first: usize, end: usize) {
        self.had_no_room |= !self.members.pushed(MembersFound {
            holder,
            stream,
            first,
            count: end.saturating_sub(first),
        });
    }

    pub const fn used_another_key(&self) -> bool {
        self.another_key_was_used
    }

    fn members_of(&self, holder: usize) -> Option<MembersFound> {
        let members = self.members.as_slice();
        members
            .get(members.partition_point(|found| found.holder < holder))
            .copied()
            .filter(|found| found.holder == holder)
    }
}

#[derive(Debug, Clone, Copy)]
struct FoundAgain {
    first: usize,
    before: MembersFound,
}

enum WalkedBefore {
    As(HandedOn),
    NotReached,
    NotFound,
}

pub struct WalkWithoutPrograms<'o> {
    pub document: DocumentBytes<'o>,
    pub flags: DocumentFlags,
    pub walk: WalkingAgain<'o>,
}

pub struct WalkingAgain<'o> {
    before: WalkWithPrograms,
    readings_before: Option<RememberedReadings>,
    found_again: ChargedList<FoundAgain>,
    next: usize,
    page_text: PageText<'o>,
    a_part_was_handed_on: bool,
    left_an_lzw_stream_encoded: bool,
}

impl<'o> WalkWithoutPrograms<'o> {
    pub fn after(
        before: WalkWithPrograms,
        readings_before: Option<RememberedReadings>,
        document: &DocumentBytes<'o>,
        context: &mut ModuleContext,
    ) -> Option<Self> {
        let work = context
            .work_beyond_the_reference()
            .filter(|_| is_read_by_the_format_too(context) && !before.had_no_room);
        let Some(work) = work else {
            context.reached_silently(Limit::DamagedStructure);
            return None;
        };
        Some(Self {
            document: document
                .read_beside(document.object().clone().read_again_and_metered_by(work)),
            flags: DocumentFlags::NONE,
            walk: WalkingAgain {
                before,
                readings_before,
                found_again: ChargedList::within(context.regenerated_reading()),
                next: 0,
                page_text: PageText::NotWanted,
                a_part_was_handed_on: false,
                left_an_lzw_stream_encoded: false,
            },
        })
    }
}

impl<'o> WalkingAgain<'o> {
    pub const fn left_an_lzw_stream_encoded(&self) -> bool {
        self.left_an_lzw_stream_encoded
    }

    pub fn starts(
        &mut self,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let Some(beyond) = context.beyond_the_reference() else {
            self.ends_early(context);
            return Ok(());
        };
        extraction
            .streams
            .meter_later_readings_by(&beyond.work(), beyond.regenerated_reading());
        extraction.streams.are_walked_again();
        extraction.table.keeps_the_documents_own_objects();
        extraction.table.read_afresh();
        read_objects(
            extraction.document,
            extraction.table,
            extraction.flags,
            &mut |_| {},
        );
        self.left_an_lzw_stream_encoded = extraction
            .table
            .lzw_streams_follow(beyond.content_switches().lzw_streams);
        let read = extraction.document.take_failure();
        self.read(read.map_err(ModuleError::from), context)?;
        Ok(())
    }

    fn ends_early(&mut self, context: &mut ModuleContext) {
        self.next = usize::MAX;
        self.page_text = PageText::NotWanted;
        if !context.scan_stopped() {
            context.reached_silently(Limit::DamagedStructure);
        }
    }

    pub fn next_part(
        &mut self,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if std::mem::take(&mut self.a_part_was_handed_on)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            context.reached_silently(Limit::DamagedStructure);
        }
        while !context.scan_stopped() {
            let page_text = std::mem::replace(&mut self.page_text, PageText::NotWanted);
            let index = self.next;
            let is_a_page_text = matches!(page_text, PageText::Wanted(_));
            if !is_a_page_text && index >= extraction.table.len() {
                return Ok(None);
            }
            if let Some(limit) = context.no_place_beyond_the_reference() {
                context.reached_beyond_the_reference(limit);
                self.ends_early(context);
                return Ok(None);
            }
            let part = if is_a_page_text {
                self.part_of_the_page_text(page_text, context)?
            } else {
                self.next = index.saturating_add(1);
                self.part_of_the_object(index, extraction, context)?
            };
            if part.is_some() {
                self.a_part_was_handed_on = true;
                return Ok(part);
            }
        }
        Ok(None)
    }

    fn walked_before(&self, index: usize, table: &ObjectTable) -> WalkedBefore {
        let before = match table.get(index).map(|object| object.home) {
            None => None,
            Some(Home::Document) => Some(index),
            Some(Home::ObjectStream(_)) => {
                let runs = self.found_again.as_slice();
                runs.partition_point(|run| run.first <= index)
                    .checked_sub(1)
                    .and_then(|run| runs.get(run))
                    .and_then(|run| {
                        let place = index.checked_sub(run.first)?;
                        (place < run.before.count).then(|| run.before.first.saturating_add(place))
                    })
            }
        };
        let Some(before) = before else {
            return WalkedBefore::NotFound;
        };
        self.before
            .handed_on
            .as_slice()
            .get(before)
            .map_or(WalkedBefore::NotReached, |handed_on| {
                WalkedBefore::As(*handed_on)
            })
    }

    fn part_of_the_object(
        &mut self,
        index: usize,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let before = match self.walked_before(index, extraction.table) {
            WalkedBefore::As(handed_on) => Some(handed_on),
            WalkedBefore::NotFound => None,
            WalkedBefore::NotReached => return Ok(None),
        };
        let Some(decided) = extraction.decided_for(index) else {
            return Ok(None);
        };
        let wants_page_text = decided.is_marked_for_page_text();
        let bytes_are_the_same = before.is_some_and(|before| before.bytes == decided.bytes());
        if bytes_are_the_same {
            self.stands_as_it_was_read(index, extraction, context)?;
            if decided.bytes() == BytesDecided::Nothing
                || !wants_page_text
                || before.is_some_and(|before| before.page_text)
            {
                return Ok(None);
            }
        }
        let wanted = if bytes_are_the_same {
            Wanted::ThePageTextAlone
        } else {
            Wanted::EveryPart
        };
        let Some(mut beyond) = context.beyond_the_reference() else {
            self.ends_early(context);
            return Ok(None);
        };
        let extracted = extraction.extract(decided, wanted, &mut beyond);
        let something_was_refused = beyond.has_refused_something();
        context.name_what_was_left_out_of(beyond);
        if something_was_refused {
            context.reached_silently(Limit::DamagedStructure);
        }
        let read = extraction.read_by_the_reference.take();
        if let Some(read) = read
            && !bytes_are_the_same
            && !extraction.still_encrypted
            && is_read_by_the_format_too(context)
        {
            extraction.by_the_format.remember(index, read, context);
        }
        let extracted = extraction
            .document
            .take_failure()
            .map_err(ModuleError::from)
            .and(extracted);
        let Some(Extracted::Part { bytes, page_text }) = self.read(extracted, context)? else {
            return Ok(None);
        };
        self.page_text = page_text;
        Ok((!bytes_are_the_same).then(|| found_by_debar_alone(bytes.into())))
    }

    fn stands_as_it_was_read(
        &mut self,
        index: usize,
        extraction: &mut Extraction<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if let Some(read) = self
            .readings_before
            .as_ref()
            .and_then(|readings| readings.of(index))
        {
            extraction.by_the_format.remember(index, read, context);
        }
        let Some(members) = self.before.members_of(index) else {
            return Ok(());
        };
        let Some(work) = context.work_beyond_the_reference() else {
            self.ends_early(context);
            return Ok(());
        };
        let found_again = FoundAgain {
            first: extraction.table.len(),
            before: members,
        };
        if !self.found_again.pushed(found_again) {
            self.ends_early(context);
            return Ok(());
        }
        let found = extraction.find_the_members_again(index, members.stream, work);
        self.read(found.map_err(ModuleError::from), context)?;
        Ok(())
    }

    fn part_of_the_page_text(
        &mut self,
        page_text: PageText<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let Some(text) = page_text_alone(page_text, context) else {
            self.ends_early(context);
            return Ok(None);
        };
        Ok(match self.read(text, context)? {
            Some(PageTextBytes::Kept(text)) => Some(found_by_debar_alone(PartBytes::Kept(text))),
            Some(PageTextBytes::Refused) => {
                context.reached_silently(Limit::DamagedStructure);
                None
            }
            Some(PageTextBytes::NotWanted) | None => None,
        })
    }

    fn read<T>(
        &mut self,
        read: Result<T, ModuleError>,
        context: &mut ModuleContext,
    ) -> Result<Option<T>, ModuleError> {
        Ok(match read_alone(read, context)? {
            ReadAlone::Whole(read) => Some(read),
            ReadAlone::LeftOut => {
                context.reached_silently(Limit::DamagedStructure);
                None
            }
            ReadAlone::WorkIsSpent => {
                self.ends_early(context);
                None
            }
        })
    }
}
