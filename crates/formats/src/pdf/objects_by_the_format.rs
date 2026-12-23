use std::collections::{BTreeMap, BTreeSet};

use crate::held_bytes::GrowingRoom;
use crate::pdf::document::DocumentBytes;
use crate::pdf::objects::{Home, ObjectTable, PdfObject};
use crate::pdf::reading_by_the_format::ReadByTheReference;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::{
    Head, Neighbours, ObjectHeads, ObjectRead, ObjectReader, WhatFollows, attached_files,
    count_held_at,
};

const BYTES_HELD_FOR_AN_OBJECT: u64 = 128;

pub enum ObjectsFound {
    NotYetSought,
    Heads(ObjectHeads),
    NoRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftUnlessAttached {
    pub id: u32,
    pub start: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stretch {
    start: u64,
    end: u64,
}

pub struct ObjectsByTheFormat<'o> {
    pub objects: ObjectsFound,
    pub text: Option<DocumentBytes<'o>>,
    reader: ObjectReader,
    room: Option<GrowingRoom>,
    read_whole: Vec<Stretch>,
    by_the_reference: BTreeMap<usize, ReadByTheReference>,
    left: Vec<LeftUnlessAttached>,
    attached: BTreeSet<u32>,
    members_read: bool,
    next_head: usize,
    next_read_whole: usize,
    read_whole_to: u64,
}

impl Default for ObjectsByTheFormat<'_> {
    fn default() -> Self {
        Self {
            objects: ObjectsFound::NotYetSought,
            text: None,
            reader: ObjectReader::default(),
            room: None,
            read_whole: Vec::new(),
            by_the_reference: BTreeMap::new(),
            left: Vec::new(),
            attached: BTreeSet::new(),
            members_read: false,
            next_head: 0,
            next_read_whole: 0,
            read_whole_to: 0,
        }
    }
}

impl<'o> ObjectsByTheFormat<'o> {
    pub fn held_within(&mut self, room: GrowingRoom) {
        self.room = Some(room);
    }

    const fn heads(&self) -> Option<&ObjectHeads> {
        match &self.objects {
            ObjectsFound::Heads(heads) => Some(heads),
            ObjectsFound::NotYetSought | ObjectsFound::NoRoom => None,
        }
    }

    pub fn is_listed(&self, start: u64) -> bool {
        self.heads().is_some_and(|heads| heads.is_listed(start))
    }

    fn another_starts_within(&self, start: u64, end: u64) -> bool {
        self.heads()
            .and_then(|heads| heads.next_after(start))
            .is_some_and(|next| next < end)
    }

    fn has_room_for_one_more(&mut self) -> bool {
        self.room
            .as_mut()
            .is_some_and(|room| room.grown_by(BYTES_HELD_FOR_AN_OBJECT))
    }

    pub fn remember_the_reference_s_reading(
        &mut self,
        index: usize,
        object: &PdfObject,
        read: Option<ReadByTheReference>,
    ) {
        let end = object.start.saturating_add(object.size);
        if let Some(read) = read
            && self.another_starts_within(object.start, end)
            && self.has_room_for_one_more()
        {
            self.by_the_reference.insert(index, read);
        }
    }

    pub fn object_read(
        &mut self,
        start: u64,
        listed: bool,
        table: &ObjectTable,
    ) -> Option<(ObjectRead, &DocumentBytes<'o>)> {
        let ObjectsFound::Heads(heads) = &self.objects else {
            return None;
        };
        let text = self.text.as_ref()?;
        let read = self.reader.read(
            text,
            start,
            &Neighbours {
                next_object: heads
                    .next_after(start)
                    .unwrap_or_else(|| Searchable::length(text)),
                objects_numbered: &|id| heads.numbered(id),
                counts_held_by: &|id| {
                    let held = |index: Option<usize>| table.get(index?)?.value_as_a_length;
                    [
                        heads
                            .numbered(id)
                            .starts
                            .first()
                            .and_then(|start| count_held_at(text, *start)),
                        held(table.find_last(id)),
                        held(table.find_from(first_at_or_after(table, start), id)),
                    ]
                },
            },
        );
        if read.names_an_attached_file {
            attached_files(text, start, read.end, &mut |id| {
                self.attached.insert(id);
            });
        }
        let read_whole = matches!(read.follows, WhatFollows::Stream(_) | WhatFollows::NoStream);
        if listed
            && read_whole
            && self.another_starts_within(start, read.end)
            && self.has_room_for_one_more()
        {
            if self.next_head == 0 {
                self.read_whole.push(Stretch {
                    start,
                    end: read.end,
                });
            } else {
                self.read_whole_to = self.read_whole_to.max(read.end);
            }
        }
        Some((read, self.text.as_ref()?))
    }

    pub fn next_head(&mut self, table: &ObjectTable) -> Option<Head> {
        loop {
            let head = *self.heads()?.heads().get(self.next_head)?;
            self.next_head = self.next_head.saturating_add(1);
            let read_already = table
                .get(first_at_or_after(table, head.start))
                .is_some_and(|object| object.home == Home::Document && object.start == head.start);
            while let Some(whole) = self.read_whole.get(self.next_read_whole)
                && whole.start < head.start
            {
                self.read_whole_to = self.read_whole_to.max(whole.end);
                self.next_read_whole = self.next_read_whole.saturating_add(1);
            }
            let within_another = !head.listed && head.start < self.read_whole_to;
            if !read_already && !within_another {
                return Some(head);
            }
        }
    }

    pub fn read_within(
        &self,
        head: &Head,
        table: &ObjectTable,
    ) -> (PdfObject, Option<ReadByTheReference>) {
        let around = first_at_or_after(table, head.start)
            .checked_sub(1)
            .and_then(|index| Some((table.get(index)?, *self.by_the_reference.get(&index)?)))
            .filter(|(object, _)| head.start < object.start.saturating_add(object.size));
        let Some((around, by_the_reference)) = around else {
            let alone = PdfObject::new(head.id, head.start, 0, Home::Document);
            return (alone, None);
        };
        let mut read = around.clone();
        read.id = head.id;
        read.start = head.start;
        (read, Some(by_the_reference))
    }

    pub fn leave_unless_attached(&mut self, object: &PdfObject) {
        if self.has_room_for_one_more() {
            self.left.push(LeftUnlessAttached {
                id: object.id,
                start: object.start,
            });
        }
    }

    pub const fn members_are_still_to_be_read(&mut self) -> bool {
        !self.left.is_empty() && !std::mem::replace(&mut self.members_read, true)
    }

    pub const fn attached_mut(&mut self) -> &mut BTreeSet<u32> {
        &mut self.attached
    }

    pub fn next_attached_left(&mut self) -> Option<LeftUnlessAttached> {
        while let Some(left) = self.left.pop() {
            if self.attached.contains(&left.id) {
                return Some(left);
            }
        }
        None
    }
}

fn first_at_or_after(table: &ObjectTable, start: u64) -> usize {
    table
        .objects()
        .partition_point(|object| object.home == Home::Document && object.start < start)
}
