use std::cell::RefCell;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ModuleError;
use crate::pdf::document::DocumentBytes;
use crate::pdf::object_members::{
    DocumentSearched, NumbersMet, ObjectMembers, Surroundings, id_of,
};
use crate::pdf::objects::{Home, ObjectTable, PdfObject};
use crate::pdf::reading_by_the_format::ReadByTheReference;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    CountHeld, Neighbours, NumberedObjects, ObjectHeads, ObjectRead, ObjectReader, Ration,
    RationedText, WereAllFound, WhatFollows, attached_files, count_held_at, objects_referred_to,
};

#[derive(Clone, Copy)]
struct Remembered {
    index: usize,
    read: ReadByTheReference,
}

pub struct RememberedReadings {
    readings: ChargedList<Remembered>,
}

impl RememberedReadings {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            readings: ChargedList::within(memory),
        }
    }

    #[must_use]
    pub fn remembered(&mut self, index: usize, read: ReadByTheReference) -> bool {
        self.readings.pushed(Remembered { index, read })
    }

    pub fn of(&self, index: usize) -> Option<ReadByTheReference> {
        let readings = self.readings.as_slice();
        readings
            .get(readings.partition_point(|remembered| remembered.index < index))
            .filter(|remembered| remembered.index == index)
            .map(|remembered| remembered.read)
    }

    pub fn one_from_was_damaged(&self, index: usize) -> bool {
        self.readings
            .as_slice()
            .iter()
            .any(|remembered| remembered.index >= index && remembered.read.damaged)
    }
}

pub struct Candidate {
    pub object: PdfObject,
    pub by_the_reference: Option<ReadByTheReference>,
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
    ) -> Self {
        Self {
            ration: Ration::for_a_document_of(Searchable::length(&text)),
            text,
            header,
            heads,
            reader: ObjectReader::default(),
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

    pub const fn something_was_left_out(&self) -> bool {
        self.a_stream_was_left_out || self.attached.one_was_refused() || self.ration.is_spent()
    }

    pub fn failure_to_read_members(&mut self) -> Result<(), ModuleError> {
        self.members.failure_taken()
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
                if head.is_some_and(|head| head.start == object.start) {
                    self.next_head = self.next_head.saturating_add(1);
                }
                let read = remembered.and_then(|remembered| remembered.of(self.next_in_the_table));
                self.next_in_the_table = self.next_in_the_table.saturating_add(1);
                self.leaves_no_stream_before(object.start);
                return Some(Candidate {
                    object: object.clone(),
                    by_the_reference: read,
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
            attached,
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
        if read.names_an_attached_file {
            attached_files(&text, start, &mut |number| attached.meet(number));
        }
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
        self.members
            .attached_files_are_sought(&searched, surroundings, &mut self.attached)?;
        self.a_stream_was_left_out |= self.members.an_attached_file_may_be_unknown();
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
        members.are_all_sought(&searched, surroundings)?;
        let numbered = heads.numbered(number);
        self.a_stream_was_left_out |= numbered.is_err();
        let numbered = numbered
            .into_iter()
            .flatten()
            .map(|head| (id_of(head), head.start));
        let listed = members
            .listed_as(number)
            .map(|listed| (listed.id, listed.start));
        for (id, start) in numbered.chain(listed) {
            text.count_an_object_read();
            if text.refused() {
                break;
            }
            self.a_stream_was_left_out |= !attached_objects.pushed(AttachedObject { id, start });
            objects_referred_to(&text, start, &mut |number| attached.meet(number));
        }
        members.each_value(number, &searched, surroundings, &mut |member, start| {
            objects_referred_to(member, start, &mut |number| attached.meet(number));
        })?;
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
        .and_then(|index| Some((table.get(index)?, remembered?.of(index)?)))
        .filter(|(object, _)| start < object.start.saturating_add(object.size));
    around.map_or_else(
        || Candidate {
            object: PdfObject::new(id, start, 0, Home::Document),
            by_the_reference: None,
        },
        |(object, read)| {
            let mut object = object.clone();
            object.id = id;
            object.start = start;
            Candidate {
                object,
                by_the_reference: Some(read),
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
    fn had_no_failure(&self, read: Result<(), ModuleError>) -> bool {
        let succeeded = read.is_ok();
        if !succeeded {
            *self.failure.borrow_mut() = read;
        }
        succeeded
    }

    fn members_are_sought(&self) -> bool {
        let sought = self
            .members
            .borrow_mut()
            .are_all_sought(self.searched, self.surroundings);
        self.had_no_failure(sought)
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
        if !self.members_are_sought() {
            return WereAllFound::No;
        }
        let members = &mut **self.members.borrow_mut();
        for listed in members.listed_as(number) {
            self.text.count_an_object_read();
            read(self.text, listed.start);
        }
        let members_read = members.each_value(number, self.searched, self.surroundings, read);
        if self.had_no_failure(members_read) && !members.one_is_unknown() && !self.text.refused() {
            WereAllFound::Yes
        } else {
            WereAllFound::No
        }
    }

    fn each_count(&self, number: u32, take: &mut dyn FnMut(CountHeld)) -> WereAllFound {
        for head in self.searched.heads.numbered(number).into_iter().flatten() {
            self.text.count_an_object_read();
            if let Some(count) = count_held_at(self.text, head.start) {
                take(count);
            }
        }
        if !self.members_are_sought() {
            return WereAllFound::No;
        }
        let members = self.members.borrow();
        members.each_count(number, take);
        for listed in members.listed_as(number) {
            if let Some(count) = count_held_at(self.text, listed.start) {
                take(count);
            }
        }
        if members.one_is_unknown() || self.text.refused() {
            WereAllFound::No
        } else {
            WereAllFound::Yes
        }
    }
}
