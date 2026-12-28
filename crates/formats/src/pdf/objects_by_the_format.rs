use std::cell::RefCell;

use crate::charged_list::ChargedList;
use crate::context::LzwStreams;
use crate::held_bytes::BoundedMemory;
use crate::module::ModuleError;
use crate::pdf::document::DocumentBytes;
use crate::pdf::object_members::{
    DocumentSearched, NumbersMet, ObjectMembers, Surroundings, id_of,
};
use crate::pdf::objects::{Home, MOST_OBJECTS, Mark, ObjectTable, PdfObject};
use crate::pdf::reading_by_the_format::ReadByTheReference;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    Neighbours, NumberedObjects, ObjectHeads, ObjectRead, ObjectReader, Ration, RationedText,
    WereAllFound, WhatFollows, count_held_at, objects_referred_to,
};

#[derive(Clone, Copy)]
struct FirstReading {
    index: usize,
    read: ReadByTheReference,
}

#[derive(Clone, Copy)]
struct LaterReading {
    index: usize,
    read: ReadLater,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLater {
    pub by_the_reference: Option<ReadByTheReference>,
    pub was_a_content: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadBefore {
    pub by_the_reference: Option<ReadByTheReference>,
    pub was_a_content: bool,
    pub was_read_later: bool,
}

pub struct RememberedReadings {
    first_readings: ChargedList<FirstReading>,
    later_readings: Option<ChargedList<LaterReading>>,
}

fn at_index<T: Copy>(readings: &[T], index: usize, index_of: impl Fn(&T) -> usize) -> Option<T> {
    readings
        .get(readings.partition_point(|reading| index_of(reading) < index))
        .filter(|reading| index_of(reading) == index)
        .copied()
}

impl RememberedReadings {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            first_readings: ChargedList::within(memory),
            later_readings: None,
        }
    }

    #[must_use]
    pub fn remembered(&mut self, index: usize, read: ReadByTheReference) -> bool {
        self.first_readings.pushed(FirstReading { index, read })
    }

    #[must_use]
    pub fn remembered_later(
        &mut self,
        index: usize,
        read: ReadLater,
        memory: &BoundedMemory,
    ) -> bool {
        self.later_readings
            .get_or_insert_with(|| ChargedList::within(memory))
            .pushed(LaterReading { index, read })
    }

    fn later_readings(&self) -> &[LaterReading] {
        self.later_readings
            .as_ref()
            .map_or(&[], ChargedList::as_slice)
    }

    pub fn first_of(&self, index: usize) -> Option<ReadByTheReference> {
        at_index(self.first_readings.as_slice(), index, |first| first.index).map(|first| first.read)
    }

    pub fn of(&self, index: usize) -> ReadBefore {
        at_index(self.later_readings(), index, |later| later.index).map_or_else(
            || ReadBefore {
                by_the_reference: self.first_of(index),
                ..ReadBefore::default()
            },
            |later| ReadBefore {
                by_the_reference: later.read.by_the_reference,
                was_a_content: later.read.was_a_content,
                was_read_later: true,
            },
        )
    }

    pub fn one_from_was_damaged(&self, index: usize) -> bool {
        let first_readings = self
            .first_readings
            .as_slice()
            .iter()
            .map(|first| (first.index, Some(first.read)));
        let later_readings = self
            .later_readings()
            .iter()
            .map(|later| (later.index, later.read.by_the_reference));
        first_readings
            .chain(later_readings)
            .any(|(at, read)| at >= index && read.is_some_and(|read| read.damaged))
    }
}

pub struct Candidate {
    pub object: PdfObject,
    pub read_before: ReadBefore,
}

impl Candidate {
    pub fn is_a_content(&self) -> bool {
        self.object.marks.has(Mark::Contents) || self.read_before.was_a_content
    }
}

#[derive(Clone, Copy)]
struct AttachedObject {
    id: u32,
    start: u64,
}

pub struct ObjectsByTheFormat<'o> {
    text: DocumentBytes<'o>,
    ration: Ration,
    header: u64,
    heads: ObjectHeads,
    reader: ObjectReader,
    next_head: usize,
    next_in_the_table: usize,
    read_whole_to: u64,
    opened_on_its_own_to: u64,
    a_stream_was_left_out: bool,
    members: ObjectMembers<'o>,
    attached: NumbersMet,
    one_is_left_unless_attached: bool,
    attached_objects: ChargedList<AttachedObject>,
}

impl<'o> ObjectsByTheFormat<'o> {
    pub fn new(
        text: DocumentBytes<'o>,
        header: u64,
        heads: ObjectHeads,
        memory: &BoundedMemory,
        lzw_streams: LzwStreams,
    ) -> Self {
        Self {
            ration: Ration::for_a_document_of(Searchable::length(&text)),
            text,
            header,
            heads,
            reader: ObjectReader::of(lzw_streams),
            next_head: 0,
            next_in_the_table: 0,
            read_whole_to: 0,
            opened_on_its_own_to: 0,
            a_stream_was_left_out: false,
            members: ObjectMembers::within(memory),
            attached: NumbersMet::within(memory),
            one_is_left_unless_attached: false,
            attached_objects: ChargedList::within(memory),
        }
    }

    pub const fn text(&self) -> &DocumentBytes<'o> {
        &self.text
    }

    pub const fn next_in_the_table(&self) -> usize {
        self.next_in_the_table
    }

    pub const fn left_an_lzw_stream_encoded(&self) -> bool {
        self.reader.left_an_lzw_stream_encoded() || self.members.left_an_lzw_stream_encoded()
    }

    pub const fn something_was_left_out(&self) -> bool {
        self.a_stream_was_left_out || self.attached.one_was_refused() || self.ration.is_spent()
    }

    pub fn failure_to_read_members(&mut self) -> Result<(), ModuleError> {
        self.members.failure_taken()
    }

    pub fn let_go_of_the_pages_of_members_read(&self) {
        self.members.let_go_of_the_pages_read();
    }

    pub const fn ration_is_spent(&self) -> bool {
        self.ration.is_spent()
    }

    pub fn ration_covers(&self, bytes: u64) -> bool {
        self.ration.covers(bytes)
    }

    pub const fn one_is_left_unless_attached(&mut self) {
        self.one_is_left_unless_attached = true;
    }

    pub fn is_opened_on_its_own(&mut self, end: u64) {
        self.opened_on_its_own_to = self.opened_on_its_own_to.max(end);
    }

    pub fn next_object(
        &mut self,
        until: u64,
        table: &ObjectTable,
        remembered: Option<&RememberedReadings>,
    ) -> Option<Candidate> {
        loop {
            let head = self
                .heads
                .heads()
                .get(self.next_head)
                .filter(|head| head.start < until)
                .copied();
            let by_the_reference = table
                .get(self.next_in_the_table)
                .filter(|object| object.home == Home::Document && object.start < until);
            if let Some(object) = by_the_reference
                && head.is_none_or(|head| object.start <= head.start)
            {
                let is_past_the_count = self.next_in_the_table >= MOST_OBJECTS;
                if head.is_some_and(|head| {
                    head.start == object.start && (id_of(&head) == object.id || !is_past_the_count)
                }) {
                    self.next_head = self.next_head.saturating_add(1);
                }
                let read_before = remembered.map_or_else(ReadBefore::default, |remembered| {
                    remembered.of(self.next_in_the_table)
                });
                self.next_in_the_table = self.next_in_the_table.saturating_add(1);
                self.leaves_no_stream_before(object.start);
                return Some(Candidate {
                    object: object.clone(),
                    read_before,
                });
            }
            let Some(head) = head else {
                self.leaves_no_stream_before(until.min(Searchable::length(&self.text)));
                return None;
            };
            self.next_head = self.next_head.saturating_add(1);
            if head.start < self.opened_on_its_own_to {
                self.members.a_head_is_passed_over();
                self.one_is_left_unless_attached = true;
                continue;
            }
            self.leaves_no_stream_before(head.start);
            return Some(candidate_at(id_of(&head), head.start, table, remembered));
        }
    }

    fn leaves_no_stream_before(&mut self, start: u64) {
        self.a_stream_was_left_out |= self.heads.a_stream_begins_within(self.read_whole_to, start);
        self.read_whole_to = self.read_whole_to.max(start);
    }

    pub fn object_read(
        &mut self,
        object: &PdfObject,
        surroundings: &Surroundings<'_>,
    ) -> Result<ObjectRead, ModuleError> {
        let start = object.start;
        let Self {
            text: document,
            ration,
            header,
            heads,
            reader,
            members,
            ..
        } = self;
        let text = RationedText::new(document, ration);
        let searched = DocumentSearched {
            document,
            ration,
            header: *header,
            heads,
        };
        let claimants = Claimants {
            text: &text,
            searched: &searched,
            surroundings,
            members: RefCell::new(&mut *members),
            failure: RefCell::new(Ok(())),
        };
        let read = reader.read(
            &text,
            start,
            &Neighbours {
                next_object: heads
                    .next_after(start)
                    .map_or_else(|| Searchable::length(document), |next| next.start),
                numbered: &claimants,
            },
        );
        claimants.failure.into_inner()?;
        members.held_by_an_object_read(object.id, start, &read.follows, &searched, surroundings);
        document.take_failure()?;
        if read.follows != WhatFollows::Unsettled {
            self.read_whole_to = self.read_whole_to.max(read.end);
        }
        Ok(read)
    }

    pub fn next_attached_object(
        &mut self,
        table: &ObjectTable,
        remembered: Option<&RememberedReadings>,
        surroundings: &Surroundings<'_>,
    ) -> Result<Option<Candidate>, ModuleError> {
        if !self.one_is_left_unless_attached {
            return Ok(None);
        }
        let searched = DocumentSearched {
            document: &self.text,
            ration: &self.ration,
            header: self.header,
            heads: &self.heads,
        };
        let were_all_found =
            self.members
                .attached_files_are_sought(&searched, surroundings, &mut self.attached)?;
        self.a_stream_was_left_out |= were_all_found == WereAllFound::No;
        loop {
            if let Some(attached) = self.attached_objects.pop() {
                return Ok(Some(candidate_at(
                    attached.id,
                    attached.start,
                    table,
                    remembered,
                )));
            }
            let Some(number) = self.attached.next_to_be_followed() else {
                return Ok(None);
            };
            self.follow(number, surroundings)?;
        }
    }

    fn follow(&mut self, number: u32, surroundings: &Surroundings<'_>) -> Result<(), ModuleError> {
        let Self {
            text: document,
            ration,
            header,
            heads,
            members,
            attached,
            attached_objects,
            ..
        } = self;
        let text = RationedText::new(document, ration);
        let searched = DocumentSearched {
            document,
            ration,
            header: *header,
            heads,
        };
        let were_all_sought = members.are_all_sought(&searched, surroundings)?;
        let numbered = heads.numbered(number);
        self.a_stream_was_left_out |= numbered.is_err();
        let numbered = numbered
            .into_iter()
            .flatten()
            .map(|head| (id_of(head), head.start));
        let mut one_had_no_room = false;
        let mut follows = |id: u32, start: u64| {
            text.count_an_object_read();
            if !text.refused() {
                one_had_no_room |= !attached_objects.pushed(AttachedObject { id, start });
                objects_referred_to(&text, start, &mut |number| attached.meet(number));
            }
        };
        for (id, start) in numbered {
            follows(id, start);
        }
        let were_all_listed = members.each_listed(number, &mut |object| {
            follows(object.id, object.start);
        });
        self.a_stream_was_left_out |= one_had_no_room;
        let were_all_read =
            members.each_value(number, &searched, surroundings, &mut |member, start| {
                objects_referred_to(member, start, &mut |number| attached.meet(number));
            })?;
        let were_all_found = were_all_sought.and(were_all_listed).and(were_all_read);
        self.a_stream_was_left_out |= were_all_found == WereAllFound::No;
        Ok(document.take_failure()?)
    }
}

fn candidate_at(
    id: u32,
    start: u64,
    table: &ObjectTable,
    remembered: Option<&RememberedReadings>,
) -> Candidate {
    let around = table
        .objects()
        .partition_point(|object| object.home == Home::Document && object.start <= start)
        .checked_sub(1)
        .and_then(|index| {
            let object = table.get(index)?;
            let read_before = remembered?.of(index);
            (read_before.by_the_reference.is_some() || read_before.was_a_content)
                .then_some((object, read_before))
        })
        .filter(|(object, _)| start < object.start.saturating_add(object.size));
    around.map_or_else(
        || Candidate {
            object: PdfObject::new(id, start, 0, Home::Document),
            read_before: ReadBefore::default(),
        },
        |(object, read_before)| {
            let mut object = object.clone();
            object.id = id;
            object.start = start;
            Candidate {
                object,
                read_before,
            }
        },
    )
}

struct Claimants<'c, 'o> {
    text: &'c RationedText<'c, DocumentBytes<'o>>,
    searched: &'c DocumentSearched<'c, 'o>,
    surroundings: &'c Surroundings<'c>,
    members: RefCell<&'c mut ObjectMembers<'o>>,
    failure: RefCell<Result<(), ModuleError>>,
}

impl Claimants<'_, '_> {
    fn unless_it_failed(&self, read: Result<WereAllFound, ModuleError>) -> WereAllFound {
        read.unwrap_or_else(|failure| {
            *self.failure.borrow_mut() = Err(failure);
            WereAllFound::No
        })
    }

    fn members_are_sought(&self) -> WereAllFound {
        let sought = self
            .members
            .borrow_mut()
            .are_all_sought(self.searched, self.surroundings);
        self.unless_it_failed(sought)
    }
}

impl NumberedObjects for Claimants<'_, '_> {
    fn each_value(&self, number: u32, read: &mut dyn FnMut(&dyn Searchable, u64)) -> WereAllFound {
        let Ok(heads) = self.searched.heads.numbered(number) else {
            return WereAllFound::No;
        };
        for head in heads {
            self.text.count_an_object_read();
            read(self.text, head.start);
        }
        let were_all_sought = self.members_are_sought();
        if self.failure.borrow().is_err() {
            return WereAllFound::No;
        }
        let members = &mut **self.members.borrow_mut();
        let were_all_listed = members.each_listed(number, &mut |listed| {
            self.text.count_an_object_read();
            read(self.text, listed.start);
        });
        let were_all_read = members.each_value(number, self.searched, self.surroundings, read);
        were_all_sought
            .and(were_all_listed)
            .and(self.unless_it_failed(were_all_read))
            .and(WereAllFound::unless(self.text.refused()))
    }

    fn each_count(&self, number: u32, take: &mut dyn FnMut(Option<u64>)) -> WereAllFound {
        for head in self.searched.heads.numbered(number).into_iter().flatten() {
            self.text.count_an_object_read();
            take(count_held_at(self.text, head.start));
        }
        let were_all_sought = self.members_are_sought();
        if self.failure.borrow().is_err() {
            return WereAllFound::No;
        }
        let members = self.members.borrow();
        let were_all_counted = members.each_count(number, self.text, take);
        let were_all_listed = members.each_listed(number, &mut |listed| {
            take(count_held_at(self.text, listed.start));
        });
        were_all_sought
            .and(were_all_counted)
            .and(were_all_listed)
            .and(WereAllFound::unless(self.text.refused()))
    }
}
