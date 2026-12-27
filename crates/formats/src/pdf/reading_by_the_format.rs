use debar_image::FoundBy;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::context::ModuleContext;
use crate::held_bytes::ChargedRoom;
use crate::limits::Limit;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::pdf::ciphers::{Deciphering, Decryption};
use crate::pdf::document::DocumentBytes;
use crate::pdf::extraction::Extraction;
use crate::pdf::filter_chain::{
    BytesRead, ChainVerdict, Content, StreamWindow, is_left_as_stored, read_as_the_format_defines,
};
use crate::pdf::filters::EndOfTheData;
use crate::pdf::object_members::Surroundings;
use crate::pdf::objects::{Filter, Mark, PdfObject};
use crate::pdf::objects_by_the_format::{
    Candidate, ObjectsByTheFormat, ReadBefore, ReadLater, RememberedReadings,
};
use crate::pdf::searchable::Searchable;
use crate::pdf::settled_reading::{Decoded, DoubtfulReading, Undone};
use crate::pdf::syntax::{
    EndsWhere, FilterRead, Holds, ObjectHeads, StreamDictionary, StreamRead, Unsettled,
    WhatFollows, after_the_white_space_at,
};

const START_OF_A_DOCUMENT: &[u8] = b"%PDF-";
const LINE_END_BYTES: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadByTheReference {
    pub first_tried_at: u64,
    pub start: u64,
    pub length: u64,
    pub refused_by_a_filter: bool,
    pub damaged: bool,
    pub ends: EndOfTheData,
    pub decoded_whole: bool,
    pub gives: Gives,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gives {
    WhatIsStored,
    WhatInflatesWhole,
    OtherBytes,
}

impl ReadByTheReference {
    pub fn as_empty(start: u64) -> Self {
        Self {
            first_tried_at: start,
            start,
            length: 0,
            refused_by_a_filter: false,
            damaged: false,
            ends: EndOfTheData::WhereTheInputEnds,
            decoded_whole: false,
            gives: Gives::OtherBytes,
        }
    }

    pub fn of(
        window: &StreamWindow<'_>,
        filters: &[Filter],
        verdict: &ChainVerdict,
        damaged: bool,
    ) -> Self {
        let from = match verdict.scanned {
            Content::Decoded { .. } => verdict.decoded_from,
            Content::Raw | Content::Nothing => 0,
        };
        let decoded_whole = matches!(verdict.scanned, Content::Decoded { .. })
            && verdict.ends == EndOfTheData::Marked
            && verdict.refused_by.is_none()
            && !damaged;
        let gives = match verdict.scanned {
            Content::Raw if !window.is_deciphered() => Gives::WhatIsStored,
            Content::Decoded { .. }
                if decoded_whole && filters == [Filter::Flate] && !window.is_deciphered() =>
            {
                Gives::WhatInflatesWhole
            }
            Content::Raw | Content::Decoded { .. } | Content::Nothing => Gives::OtherBytes,
        };
        Self {
            first_tried_at: window.offset,
            start: window.offset.saturating_add(from),
            length: window.length.saturating_sub(from),
            refused_by_a_filter: verdict.refused_by.is_some(),
            damaged,
            ends: verdict.ends,
            decoded_whole,
            gives,
        }
    }

    pub fn gives_what_was_given_before(&self, before: &Self) -> bool {
        let starts_there_too =
            self.first_tried_at == before.first_tried_at && self.start == before.start;
        match (self.gives, before.gives) {
            (Gives::WhatIsStored, Gives::WhatIsStored) => {
                starts_there_too && self.length == before.length
            }
            (Gives::WhatInflatesWhole, Gives::WhatInflatesWhole) => starts_there_too,
            (
                Gives::WhatIsStored | Gives::WhatInflatesWhole | Gives::OtherBytes,
                Gives::WhatIsStored | Gives::WhatInflatesWhole | Gives::OtherBytes,
            ) => false,
        }
    }

    fn gives_what_the_format_reads(&self, read: &StreamRead, deciphering: &Deciphering) -> bool {
        let is_the_same_window = self.first_tried_at == read.start
            && self.start == read.start
            && self.length == read.length;
        let decoded_alike = match self.gives {
            Gives::WhatIsStored => is_left_as_stored(&read.dictionary.filters),
            Gives::WhatInflatesWhole => matches!(
                read.dictionary.filters.as_slice(),
                [FilterRead {
                    filter: Filter::Flate,
                    prediction: None,
                }]
            ),
            Gives::OtherBytes => false,
        };
        is_the_same_window && decoded_alike && *deciphering == Deciphering::Copied
    }

    const fn how_it_was_decoded(&self) -> Decoded {
        Decoded {
            filters: if self.refused_by_a_filter || self.damaged {
                Undone::NotEveryFilter
            } else {
                Undone::EveryFilter
            },
            ends: self.ends,
        }
    }
}

pub fn is_read_by_the_format_too(context: &ModuleContext) -> bool {
    context.content_the_reference_passes_over_is_scanned()
        && context.work_beyond_the_reference().is_some()
}

struct StreamByTheFormat<'o> {
    holds_more_than_its_data: bool,
    opened_as_the_reference_reads_it: bool,
    read: StreamRead,
    window: StreamWindow<'o>,
}

impl StreamByTheFormat<'_> {
    fn bytes_held(&self) -> u64 {
        u64::try_from(size_of::<Self>())
            .unwrap_or(u64::MAX)
            .saturating_add(self.read.dictionary.bytes_held_beside_it())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attached {
    Shown,
    NotShown,
}

enum ReadAgain<'o> {
    TheSame(DoubtfulReading<()>),
    TheSameUnlessAttached(DoubtfulReading<()>),
    OnlyIfAttached,
    Otherwise(Box<StreamByTheFormat<'o>>),
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    TheObjectAt(u64),
    TheEnd,
}

enum ObjectsFound<'o> {
    NotYetSought,
    Found(Box<ObjectsByTheFormat<'o>>),
    NotToBeFound,
}

#[derive(Default)]
struct Alternatives<'o> {
    waiting: Vec<StreamByTheFormat<'o>>,
    room_for_those_waiting: Option<ChargedRoom>,
    one_was_inflated_whole: bool,
    one_was_refused_outright: bool,
    the_reference_met_damage: bool,
}

pub struct ReadingByTheFormat<'o> {
    remembered: Option<RememberedReadings>,
    found: ObjectsFound<'o>,
    alternatives: Alternatives<'o>,
}

impl Default for ReadingByTheFormat<'_> {
    fn default() -> Self {
        Self {
            remembered: None,
            found: ObjectsFound::NotYetSought,
            alternatives: Alternatives::default(),
        }
    }
}

impl ReadingByTheFormat<'_> {
    pub fn first_read(&self, index: usize) -> Option<ReadByTheReference> {
        self.remembered.as_ref()?.first_of(index)
    }

    pub fn is_read_later(&mut self, index: usize, read: ReadLater, context: &mut ModuleContext) {
        if self.remembered.is_none() {
            self.remembered = context
                .reading_beyond_the_reference()
                .map(RememberedReadings::within);
        }
        let had_room = self
            .remembered
            .as_mut()
            .is_none_or(|all| all.remembered_later(index, read, context.regenerated_reading()));
        if !had_room {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
        }
    }

    pub fn remember(
        &mut self,
        index: usize,
        read: ReadByTheReference,
        context: &mut ModuleContext,
    ) {
        if self.remembered.is_none() {
            self.remembered = context
                .reading_beyond_the_reference()
                .map(RememberedReadings::within);
        }
        let had_room = self
            .remembered
            .as_mut()
            .is_some_and(|remembered| remembered.remembered(index, read));
        if !had_room {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
            if read.damaged {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
    }

    pub const fn left_an_lzw_stream_encoded(&self) -> bool {
        matches!(&self.found, ObjectsFound::Found(objects) if objects.left_an_lzw_stream_encoded())
    }

    fn name_what_was_left_out(&self, context: &mut ModuleContext) {
        let not_reached = match &self.found {
            ObjectsFound::Found(objects) => objects.next_in_the_table(),
            ObjectsFound::NotYetSought | ObjectsFound::NotToBeFound => 0,
        };
        let damaged = self
            .remembered
            .as_ref()
            .is_some_and(|remembered| remembered.one_from_was_damaged(not_reached));
        let left_out = matches!(
            &self.found,
            ObjectsFound::Found(objects) if objects.something_was_left_out()
        );
        if damaged || left_out {
            context.reached_silently(Limit::DamagedStructure);
        }
    }
}

impl<'o> Extraction<'_, 'o> {
    pub fn next_part_by_the_format(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if !context.scan_stopped() && self.objects_are_found_by_the_format(context)? {
            loop {
                if let Some(stream) = self.by_the_format.alternatives.waiting.pop() {
                    if let Some(part) = self.part_of(&stream, context)? {
                        return Ok(Some(part));
                    }
                    continue;
                }
                let alternatives = std::mem::take(&mut self.by_the_format.alternatives);
                if alternatives.one_was_refused_outright && !alternatives.one_was_inflated_whole {
                    context.reached_silently(Limit::DamagedStructure);
                }
                if !self.next_object_is_read(until, context)? {
                    break;
                }
            }
        }
        self.by_the_format.name_what_was_left_out(context);
        Ok(None)
    }

    fn next_object_is_read(
        &mut self,
        until: Until,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        let ObjectsFound::Found(objects) = &mut self.by_the_format.found else {
            return Ok(false);
        };
        if objects.ration_is_spent() {
            return Ok(false);
        }
        let end = match until {
            Until::TheObjectAt(start) => start,
            Until::TheEnd => u64::MAX,
        };
        let remembered = self.by_the_format.remembered.as_ref();
        if let Some(candidate) = objects.next_object(end, self.table, remembered) {
            self.object_read_by_the_format(&candidate, Attached::NotShown, context)?;
            return Ok(true);
        }
        if until != Until::TheEnd {
            return Ok(false);
        }
        let attached = objects.next_attached_object(
            self.table,
            remembered,
            &Surroundings {
                decryption: self.decryption,
                context,
            },
        );
        let members_read = objects.failure_to_read_members();
        contained_beyond_the_reference(FoundBy::DebarAlone, members_read, context)?;
        match contained_beyond_the_reference(FoundBy::DebarAlone, attached, context)? {
            Some(Some(candidate)) => {
                self.object_read_by_the_format(&candidate, Attached::Shown, context)?;
                Ok(true)
            }
            Some(None) | None => Ok(false),
        }
    }

    pub fn objects_are_found_by_the_format(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        match self.by_the_format.found {
            ObjectsFound::Found(_) => return Ok(true),
            ObjectsFound::NotToBeFound => return Ok(false),
            ObjectsFound::NotYetSought => {}
        }
        let sought = self.objects_sought(context);
        let found = contained_beyond_the_reference(FoundBy::DebarAlone, sought, context)?;
        self.by_the_format.found = match found {
            Some(Some(objects)) => ObjectsFound::Found(Box::new(objects)),
            Some(None) => {
                context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
                ObjectsFound::NotToBeFound
            }
            None => ObjectsFound::NotToBeFound,
        };
        Ok(matches!(self.by_the_format.found, ObjectsFound::Found(_)))
    }

    fn objects_sought(
        &self,
        context: &ModuleContext,
    ) -> Result<Option<ObjectsByTheFormat<'o>>, ModuleError> {
        let (Some(work), Some(memory)) = (
            context.work_beyond_the_reference(),
            context.reading_beyond_the_reference(),
        ) else {
            return Ok(None);
        };
        let document = self.document.object().clone();
        let text = self
            .document
            .read_beside(document.read_again_and_metered_by(work));
        let its_own = Some(memory);
        let beside_a_table_at_its_count = self
            .table
            .is_at_the_count()
            .then(|| context.regenerated_reading());
        let heads = [beside_a_table_at_its_count, its_own]
            .into_iter()
            .flatten()
            .find_map(|memory| ObjectHeads::found_in(&text, memory).ok());
        text.take_failure()?;
        Ok(heads.map(|heads| {
            ObjectsByTheFormat::new(
                text,
                self.header,
                heads,
                memory,
                context.content_switches().lzw_streams,
            )
        }))
    }

    fn object_read_by_the_format(
        &mut self,
        candidate: &Candidate,
        attached: Attached,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let read = self.streams_read_otherwise(candidate, attached, context);
        let read = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?;
        if let ObjectsFound::Found(objects) = &mut self.by_the_format.found {
            objects.let_go_of_the_pages_of_members_read();
            let members_read = objects.failure_to_read_members();
            contained_beyond_the_reference(FoundBy::DebarAlone, members_read, context)?;
        }
        let by_the_reference = candidate.read_before.by_the_reference;
        let damage_by_the_reference = by_the_reference.is_some_and(|read| read.damaged);
        if damage_by_the_reference && read.as_ref().is_none_or(Vec::is_empty) {
            context.reached_silently(Limit::DamagedStructure);
        }
        let mut alternatives = Alternatives {
            one_was_inflated_whole: by_the_reference.is_some_and(|read| read.decoded_whole)
                && candidate.object.filters.contains(Filter::Flate),
            the_reference_met_damage: damage_by_the_reference,
            ..Alternatives::default()
        };
        let read = read.unwrap_or_default();
        alternatives.waiting.reserve_exact(read.len());
        for read in read {
            match read {
                ReadAgain::Otherwise(stream) => alternatives.waiting.push(*stream),
                ReadAgain::TheSame(reading) | ReadAgain::TheSameUnlessAttached(reading) => {
                    let ((), doubt) = reading.taken_with_its_doubt();
                    name_a_doubt(doubt, context);
                }
                ReadAgain::OnlyIfAttached => {
                    if damage_by_the_reference {
                        context.reached_silently(Limit::DamagedStructure);
                    }
                }
                ReadAgain::Unreadable => {
                    context.reached_silently(Limit::DamagedStructure);
                }
            }
        }
        let held = alternatives
            .waiting
            .iter()
            .map(StreamByTheFormat::bytes_held)
            .fold(0, u64::saturating_add);
        alternatives.room_for_those_waiting = context
            .reading_beyond_the_reference()
            .and_then(|memory| memory.room_for(held));
        let no_room = alternatives
            .room_for_those_waiting
            .is_none()
            .then_some(Limit::RegeneratedReadingMemory);
        if let Some(limit) = context.no_place_beyond_the_reference().or(no_room)
            && !alternatives.waiting.is_empty()
        {
            context.reached_beyond_the_reference(limit);
            if damage_by_the_reference {
                context.reached_silently(Limit::DamagedStructure);
            }
            alternatives.waiting.clear();
        }
        alternatives.waiting.reverse();
        self.by_the_format.alternatives = alternatives;
        Ok(())
    }

    fn name_damage_met_by_the_reference(&self, context: &mut ModuleContext) {
        if self.by_the_format.alternatives.the_reference_met_damage {
            context.reached_silently(Limit::DamagedStructure);
        }
    }

    fn part_of(
        &mut self,
        stream: &StreamByTheFormat<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            self.name_damage_met_by_the_reference(context);
            return Ok(None);
        }
        if stream.read.dictionary.unsettled == Some(Unsettled::NotBuilt) {
            context.reached_beyond_the_reference(Limit::NotBuilt);
            return Ok(None);
        }
        let ObjectsFound::Found(objects) = &self.by_the_format.found else {
            return Ok(None);
        };
        if !objects.ration_covers(stream.window.length) {
            return Ok(None);
        }
        let bytes = self.scanned_as_the_format_reads_it(stream, context)?;
        Ok(bytes.map(|bytes| Part {
            bytes,
            role: if stream.opened_as_the_reference_reads_it {
                PartRole::OwnBytesOnlyBeyondTheReference
            } else {
                PartRole::Child {
                    kind: None,
                    found_by: FoundBy::DebarAlone,
                }
            },
        }))
    }

    fn scanned_as_the_format_reads_it(
        &mut self,
        stream: &StreamByTheFormat<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let read = read_as_the_format_defines(&stream.window, &stream.read, context);
        let Some(read) = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)? else {
            self.name_damage_met_by_the_reference(context);
            return Ok(None);
        };
        let (bytes, doubt) = read.bytes.taken_with_its_doubt();
        let alternatives = &mut self.by_the_format.alternatives;
        if read.verdict.needed_beyond_the_limit.is_some() {
            context.reached_beyond_the_reference(Limit::LargestFile);
        } else if read.verdict.is_refused_before_a_byte {
            alternatives.one_was_refused_outright = true;
        } else {
            name_a_doubt(doubt, context);
            alternatives.one_was_inflated_whole |= doubt.is_none() && is_inflated(&stream.read);
        }
        if stream.holds_more_than_its_data && !matches!(bytes, BytesRead::Nothing) {
            context.reached_beyond_the_reference(Limit::NotBuilt);
        }
        Ok(match bytes {
            BytesRead::AsStored { offset, length } => Some(PartBytes::Window {
                offset: self.header.saturating_add(offset),
                length,
            }),
            BytesRead::Decoded(decoded) => Some(PartBytes::Kept(decoded)),
            BytesRead::Nothing => None,
        })
    }

    fn streams_read_otherwise(
        &mut self,
        candidate: &Candidate,
        attached: Attached,
        context: &ModuleContext,
    ) -> Result<Vec<ReadAgain<'o>>, ModuleError> {
        let ObjectsFound::Found(objects) = &mut self.by_the_format.found else {
            return Ok(Vec::new());
        };
        let surroundings = Surroundings {
            decryption: self.decryption,
            context,
        };
        let read = objects.object_read(&candidate.object, &surroundings)?;
        let readings = match read.follows {
            WhatFollows::AStreamReadByEachClaimant(readings) => readings,
            WhatFollows::Unsettled if candidate.object.marks.has(Mark::Stream) => {
                return Ok(vec![ReadAgain::Unreadable]);
            }
            WhatFollows::Unsettled | WhatFollows::NoStream => return Ok(Vec::new()),
        };
        let text = objects.text();
        if let [read] = readings.as_slice()
            && attached == Attached::NotShown
            && read.dictionary.filters.is_empty()
            && read.dictionary.unsettled.is_none()
            && self.decryption.is_none()
            && is_scanned_as_an_object(&read.dictionary, candidate.is_a_content())
            && text
                .find(
                    START_OF_A_DOCUMENT,
                    read.start,
                    read.start.saturating_add(START_OF_A_DOCUMENT.length()),
                )
                .is_some()
        {
            objects.is_opened_on_its_own(end_of(read.start, read.length));
        }
        let document = objects.text();
        let is_deciphered = |read: &StreamRead| {
            !matches!(
                deciphering(self.decryption, &read.dictionary, candidate.object.id),
                Deciphering::Copied
            )
        };
        let gives_no_more_than_another = |read: &StreamRead| {
            !is_deciphered(read)
                && readings
                    .iter()
                    .any(|another| decodes_the_same_after_white_space(document, read, another))
        };
        let readings: Vec<ReadAgain<'o>> = readings
            .iter()
            .filter(|read| !gives_no_more_than_another(read))
            .filter_map(|read| {
                let stream = |attached| {
                    read_otherwise(document, read.clone(), candidate, attached, self.decryption)
                };
                Some(match (stream(Attached::NotShown), attached) {
                    (
                        ReadAgain::OnlyIfAttached | ReadAgain::TheSameUnlessAttached(_),
                        Attached::Shown,
                    ) => stream(Attached::Shown),
                    (_, Attached::Shown) => return None,
                    (read, Attached::NotShown) => read,
                })
            })
            .collect();
        if readings.iter().any(|read| {
            matches!(
                read,
                ReadAgain::OnlyIfAttached | ReadAgain::TheSameUnlessAttached(_)
            )
        }) {
            objects.one_is_left_unless_attached();
        }
        Ok(readings)
    }
}

fn read_otherwise<'o>(
    document: &DocumentBytes<'o>,
    read: StreamRead,
    candidate: &Candidate,
    attached: Attached,
    decryption: Option<&Decryption>,
) -> ReadAgain<'o> {
    let object = &candidate.object;
    let settled_as_the_reference_read_it = |read: &StreamRead| {
        let decoded = candidate.read_before.by_the_reference.map_or(
            Decoded {
                filters: Undone::EveryFilter,
                ends: EndOfTheData::WhereTheInputEnds,
            },
            |reference| reference.how_it_was_decoded(),
        );
        DoubtfulReading::of(()).settled_by(read, decoded)
    };
    let attached = attached == Attached::Shown;
    if !attached && !is_scanned_as_an_object(&read.dictionary, candidate.is_a_content()) {
        return ReadAgain::OnlyIfAttached;
    }
    if read.length == 0 {
        return ReadAgain::TheSame(settled_as_the_reference_read_it(&read));
    }
    let window = StreamWindow::new(document.object().clone(), read.start, read.length)
        .inflated_with(document.kept_inflater());
    let deciphering = deciphering(decryption, &read.dictionary, object.id);
    let ReadBefore {
        by_the_reference: read_by_the_reference,
        was_read_later,
        was_a_content: _,
    } = candidate.read_before;
    let by_the_reference = read_by_the_reference.filter(|read| !attached || read.decoded_whole);
    let left_as_stored = matches!(deciphering, Deciphering::Deciphered(_))
        && read.dictionary.filters.is_empty()
        && !object.marks.has(Mark::HasFilters);
    let is_a_file = attached || read.dictionary.holds == Holds::AnEmbeddedFile;
    let held_by_the_reference = read_by_the_reference
        .is_some_and(|reference| holds_all_but_a_line_end_of(&reference, object, &read));
    let a_line_end_apart = held_by_the_reference
        && read.ends_where != EndsWhere::AShorterLengthSays
        && read_by_the_reference
            .is_some_and(|reference| starts_alike_and_ends_a_line_end_later(&reference, &read));
    let read_alike =
        by_the_reference.is_some_and(|reference| gives_the_same_bytes(&reference, object, &read));
    let is_handed_on_whatever_was_read_before = was_read_later
        && !read_by_the_reference
            .is_some_and(|reference| reference.gives_what_the_format_reads(&read, &deciphering));
    if (read_alike || a_line_end_apart && !is_a_file)
        && !(left_as_stored && is_a_file)
        && !is_handed_on_whatever_was_read_before
    {
        let settled = settled_as_the_reference_read_it(&read);
        return if left_as_stored {
            ReadAgain::OnlyIfAttached
        } else if read_alike {
            ReadAgain::TheSame(settled)
        } else {
            ReadAgain::TheSameUnlessAttached(settled)
        };
    }
    let window = match deciphering {
        Deciphering::Copied => window,
        Deciphering::Deciphered(cipher) => window.deciphered_with(cipher),
        Deciphering::Refused => return ReadAgain::Unreadable,
    };
    ReadAgain::Otherwise(Box::new(StreamByTheFormat {
        holds_more_than_its_data: (object.marks.has(Mark::Contents)
            || read.dictionary.holds == Holds::Objects)
            && !held_by_the_reference
            && !read_alike,
        opened_as_the_reference_reads_it: a_line_end_apart && !left_as_stored && !was_read_later,
        read,
        window,
    }))
}

fn decodes_the_same_after_white_space(
    document: &DocumentBytes<'_>,
    read: &StreamRead,
    starting_later: &StreamRead,
) -> bool {
    let passes_over_white_space = read.dictionary.filters.first().is_some_and(|read| {
        matches!(
            read.filter,
            Filter::Flate | Filter::AsciiHex | Filter::Ascii85
        )
    });
    passes_over_white_space
        && read.dictionary == starting_later.dictionary
        && read.start < starting_later.start
        && end_of(read.start, read.length)
            <= end_of(starting_later.start, starting_later.length).saturating_add(LINE_END_BYTES)
        && starting_later.start <= after_the_white_space_at(document, read.start)
}

fn is_scanned_as_an_object(dictionary: &StreamDictionary, is_a_content: bool) -> bool {
    let names = |sought: &[Filter]| {
        dictionary
            .filters
            .iter()
            .any(|read| sought.contains(&read.filter))
    };
    if dictionary.holds == Holds::CrossReferences
        || dictionary.holds == Holds::AnImage && !names(&[Filter::Dct])
    {
        return false;
    }
    dictionary.filters.is_empty()
        || dictionary.holds == Holds::AnEmbeddedFile
        || dictionary.unsettled.is_some()
        || names(&[
            Filter::Flate,
            Filter::AsciiHex,
            Filter::Ascii85,
            Filter::Dct,
        ])
        || is_a_content
}

fn gives_the_same_bytes(
    reference: &ReadByTheReference,
    object: &PdfObject,
    read: &StreamRead,
) -> bool {
    let filters = &read.dictionary.filters;
    let the_same_filters = read.dictionary.unsettled.is_none()
        && filters.iter().all(|read| read.prediction.is_none())
        && filters
            .iter()
            .map(|read| read.filter)
            .eq(object.filters_without_repeated_keys());
    let reference_ends = end_of(reference.start, reference.length);
    let ends = end_of(read.start, read.length);
    let the_same_end = match reference.ends {
        EndOfTheData::Marked => reference_ends.abs_diff(ends) <= LINE_END_BYTES,
        EndOfTheData::WhereTheInputEnds | EndOfTheData::WithoutTheMarkItNeeds => {
            reference_ends == ends
        }
        EndOfTheData::BeforeDataLeftUndecoded => false,
    };
    let is_read_from_the_next_line_by_the_format_too = filters
        .first()
        .is_some_and(|read| read.filter == Filter::Flate)
        && reference.first_tried_at == read.start;
    let the_same_start =
        reference.start == read.start || is_read_from_the_next_line_by_the_format_too;
    reference.how_it_was_decoded().filters == Undone::EveryFilter
        && the_same_start
        && the_same_filters
        && the_same_end
}

fn holds_all_but_a_line_end_of(
    reference: &ReadByTheReference,
    object: &PdfObject,
    read: &StreamRead,
) -> bool {
    object.filters.is_empty()
        && read.dictionary.filters.is_empty()
        && read.dictionary.unsettled.is_none()
        && reference.start <= read.start.saturating_add(LINE_END_BYTES)
        && end_of(read.start, read.length)
            <= end_of(reference.start, reference.length).saturating_add(LINE_END_BYTES)
}

const fn starts_alike_and_ends_a_line_end_later(
    reference: &ReadByTheReference,
    read: &StreamRead,
) -> bool {
    reference.start == read.start
        && read.length <= reference.length
        && reference.length <= read.length.saturating_add(LINE_END_BYTES)
}

const fn end_of(start: u64, length: u64) -> u64 {
    start.saturating_add(length)
}

fn deciphering(
    decryption: Option<&Decryption>,
    dictionary: &StreamDictionary,
    id: u32,
) -> Deciphering {
    match decryption {
        Some(decryption) if !dictionary.names_its_own_cipher => {
            decryption.of_a_stream(id, dictionary.holds == Holds::AnEmbeddedFile)
        }
        _ => Deciphering::Copied,
    }
}

pub fn window_deciphered<'o>(
    window: StreamWindow<'o>,
    decryption: Option<&Decryption>,
    dictionary: &StreamDictionary,
    id: u32,
) -> Option<StreamWindow<'o>> {
    match deciphering(decryption, dictionary, id) {
        Deciphering::Copied => Some(window),
        Deciphering::Deciphered(cipher) => Some(window.deciphered_with(cipher)),
        Deciphering::Refused => None,
    }
}

fn is_inflated(read: &StreamRead) -> bool {
    read.dictionary
        .filters
        .iter()
        .any(|read| read.filter == Filter::Flate)
}

fn name_a_doubt(doubt: Option<Unsettled>, context: &mut ModuleContext) {
    match doubt {
        None => {}
        Some(Unsettled::Damaged) => context.reached_silently(Limit::DamagedStructure),
        Some(Unsettled::NotBuilt) => context.reached_beyond_the_reference(Limit::NotBuilt),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::io::Write as _;

    use debar_image::{FoundBy, ObjectKind};
    use debar_matching::WorkMeter;

    use crate::byte_store::{ByteStore, ProducedInMemory, Production, StoreError};
    use crate::context::{
        ContextOfTheObject, ModuleContext, ScannedFor, UnprovedExtraContent, WorkBeyondTheReference,
    };
    use crate::facts::{DocumentAction, Fact, ScriptLanguage};
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::Room;
    use crate::module::{ModuleOutput, Part, PartRole, PartSource as _};
    use crate::object::Object;
    use crate::pdf::document_parts::DocumentParts;
    use crate::pdf::objects::MOST_OBJECTS;

    const NATIVE: ScannedFor = ScannedFor::NativeMode;
    const COMPARED: ScannedFor = ScannedFor::AComparisonReport(UnprovedExtraContent::LeftOut);

    struct InMemory;

    impl ByteStore for InMemory {
        fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
            Ok(Box::new(ProducedInMemory::default()))
        }

        fn memory_it_can_give_back(&self) -> u64 {
            0
        }

        fn give_back_memory(&self, _bytes: u64) {}
    }

    struct ExtraWork(WorkMeter);

    impl WorkBeyondTheReference for ExtraWork {
        fn meter(&self) -> WorkMeter {
            self.0.clone()
        }
    }

    struct Read {
        objects: usize,
        extra_objects: usize,
        work: u64,
        extra_work: u64,
        facts: Vec<Fact>,
    }

    fn read(document: &[u8], scanned_for: ScannedFor) -> Read {
        read_within(document, scanned_for, WorkMeter::unlimited())
    }

    fn read_within(document: &[u8], scanned_for: ScannedFor, extra_work: WorkMeter) -> Read {
        let (work, extra_work) = (WorkMeter::unlimited(), ExtraWork(extra_work));
        let held = ProducedBytesHeld::default();
        let mut context = ModuleContext::new(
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
                found_inside_another: true,
                facts_wanted: true,
                records_wanted: false,
                current_kind: ObjectKind::Pdf,
                text_normalised_in_pieces_of: None,
            },
            None,
            work.clone(),
            &held,
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
        )
        .reading_beyond_the_reference_within(crate::BoundedMemory::default())
        .keeping_produced_bytes_in(&InMemory)
        .keeping_bytes_beyond_the_reference_in(&InMemory)
        .metering_work_beyond_the_reference_by(&extra_work)
        .scanned_for(scanned_for);
        let mut parts = DocumentParts::Unopened(Object::held(document.to_vec(), work.clone()));
        let mut extra_objects = 0;
        let mut objects = 0;
        let mut facts = Vec::new();
        while let Some(output) = parts.next(&mut context).unwrap() {
            objects += 1;
            match output {
                ModuleOutput::Part(Part {
                    role:
                        PartRole::Child {
                            found_by: FoundBy::DebarAlone,
                            ..
                        },
                    ..
                }) => extra_objects += 1,
                ModuleOutput::Fact(fact) => facts.push(fact),
                _ => {}
            }
        }
        Read {
            objects,
            extra_objects,
            work: work.spent(),
            extra_work: extra_work.0.spent(),
            facts,
        }
    }

    fn document(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut document = b"%PDF-1.7\n".to_vec();
        for (number, object) in (1..).zip(objects) {
            document.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
            document.extend_from_slice(object);
            document.extend_from_slice(b"\nendobj\n");
        }
        document
    }

    fn attached_behind_a_misleading_string() -> Vec<u8> {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![b'a'; 300_000]).unwrap();
        let data = encoder.finish().unwrap();
        [
            format!(
                "<</Desc (a stream)/Filter/FlateDecode/Length {}>>\nstream\n",
                data.len()
            )
            .as_bytes(),
            &data,
            b"\nendstream",
        ]
        .concat()
    }

    #[test]
    fn extra_work_that_is_spent_leaves_what_the_reference_scans() {
        const TOO_LITTLE_TO_DECODE: u64 = 400;
        let last = b"<</Length 4>>\nstream\ndata\nendstream".to_vec();
        let document = document(&[attached_behind_a_misleading_string(), last]);
        let compared = read(&document, COMPARED);
        for units in [0, TOO_LITTLE_TO_DECODE] {
            let native = read_within(&document, NATIVE, WorkMeter::allowing(units));
            assert_eq!(native.objects, compared.objects, "{units}");
        }
    }

    #[test]
    fn reading_a_document_as_the_format_defines_it_is_charged_to_the_extra_work_alone() {
        let document = document(&[attached_behind_a_misleading_string()]);
        let (native, compared) = (read(&document, NATIVE), read(&document, COMPARED));
        assert_eq!((native.extra_objects, compared.extra_objects), (1, 0));
        assert_eq!(native.work, compared.work);
        assert!(native.extra_work > 0);
        assert_eq!(compared.extra_work, 0);
    }

    #[test]
    fn streams_that_all_claim_one_far_end_are_read_in_proportion_to_the_document() {
        const TWICE_WITH_SOME_ROOM: u64 = 3;
        let claiming_one_end = |streams: usize| {
            let unit =
                "1 0 obj\n<</Filter/ASCIIHexDecode/Length 0000000000>>\nstream\n41 42\nendobj\n";
            let end = unit.len() * streams;
            let mut document = b"%PDF-1.7\n".to_vec();
            for stream in 0..streams {
                let data_at = unit.len() * stream + unit.find("41 42").unwrap();
                let length = format!("{:010}", end - data_at);
                document.extend_from_slice(unit.replace("0000000000", &length).as_bytes());
            }
            document.extend_from_slice(b"\nendstream\nendobj\n");
            document
        };
        let [few, many] = [500, 1000].map(|streams| read(&claiming_one_end(streams), NATIVE));
        assert!(
            many.extra_work < TWICE_WITH_SOME_ROOM * few.extra_work,
            "{} then {}",
            few.extra_work,
            many.extra_work
        );
    }

    #[test]
    fn what_an_object_past_the_count_says_the_document_does_is_told_beyond_the_reference_alone() {
        let mut objects = vec![b"<<>>".to_vec(); MOST_OBJECTS];
        objects.push(b"<</Type/EmbeddedFile>>".to_vec());
        objects.push(b"<</OpenAction<</S/Launch>>>>".to_vec());
        objects.push(b"<</S/JavaScript/JS(a script)>>".to_vec());
        let document = document(&objects);

        assert_eq!(
            read(&document, NATIVE).facts,
            [
                Fact::Script(ScriptLanguage::JavaScript),
                Fact::DocumentAction(DocumentAction::ActsOnOpening),
                Fact::DocumentAction(DocumentAction::LaunchesProgram),
                Fact::DocumentAction(DocumentAction::AttachesFile),
            ]
        );
        assert_eq!(read(&document, COMPARED).facts, []);
    }

    #[test]
    fn extra_work_spent_among_the_objects_past_the_count_leaves_what_the_reference_reads() {
        let mut objects = vec![b"<<>>".to_vec(); MOST_OBJECTS];
        objects[0] = b"<</S/JavaScript/JS(a script)>>".to_vec();
        objects.resize(MOST_OBJECTS * 2, b"<</S/JavaScript/JS(a script)>>".to_vec());
        let document = document(&objects);
        let compared = read(&document, COMPARED);
        assert_eq!(compared.facts, [Fact::Script(ScriptLanguage::JavaScript)]);
        let whole = read(&document, NATIVE).extra_work;
        for share in [0, 8, 4, 2] {
            let units = whole.checked_div(share).unwrap_or(0);
            let native = read_within(&document, NATIVE, WorkMeter::allowing(units));
            assert_eq!(native.facts, compared.facts, "{units}");
            assert_eq!(native.work, compared.work, "{units}");
        }
    }
}
