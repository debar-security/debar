use std::cell::RefCell;
use std::collections::BTreeSet;

use debar_matching::ByteWork;

use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::module::ModuleError;
use crate::object::Object;
use crate::pdf::ciphers::Decryption;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::{BytesRead, StreamWindow, read_as_the_format_defines};
use crate::pdf::objects::object_id;
use crate::pdf::reading_by_the_format::window_deciphered;
use crate::pdf::searchable::Searchable;
use crate::pdf::settled_reading::DoubtfulReading;
use crate::pdf::syntax::{
    Head, ListedAt, MemberAt, Neighbours, NumberedObjects, ObjectHeads, ObjectReader, Ration,
    RationedText, RowsOfAStream, StreamRead, WereAllFound, WhatFollows, count_held_at,
    each_attached_file_named_in, each_member_listed, each_row_of_a_table, lowest_bits_of,
    may_hold_members_or_rows, rows_laid_out_by, value_of_the_object_at,
};

const BYTES_HELD_FOR_A_NUMBER: u64 = 128;
const BYTES_COUNTED_FOR_A_ROW: u64 = 16;

pub struct Surroundings<'s> {
    pub decryption: Option<&'s Decryption>,
    pub context: &'s ModuleContext<'s>,
}

pub struct NumbersMet {
    met: BTreeSet<u32>,
    to_be_followed: Vec<u32>,
    room: GrowingRoom,
    one_was_refused: bool,
}

impl NumbersMet {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            met: BTreeSet::new(),
            to_be_followed: Vec::new(),
            room: memory.growing_room(),
            one_was_refused: false,
        }
    }

    pub fn meet(&mut self, number: u32) {
        if self.met.contains(&number) {
            return;
        }
        if self.room.grown_by(BYTES_HELD_FOR_A_NUMBER) {
            self.met.insert(number);
            self.to_be_followed.push(number);
        } else {
            self.one_was_refused = true;
        }
    }

    pub fn next_to_be_followed(&mut self) -> Option<u32> {
        self.to_be_followed.pop()
    }

    pub const fn one_was_refused(&self) -> bool {
        self.one_was_refused
    }
}

#[derive(Clone, Copy)]
struct Member {
    number: u32,
    holder: u32,
    at: u32,
}

#[derive(Clone, Copy)]
struct CountOfAMember {
    number: u32,
    count: u64,
}

#[derive(Default)]
struct Sought {
    holders: bool,
    attached_files: bool,
    members: bool,
}

#[derive(Clone, Copy)]
pub struct ListedObject {
    pub number: u32,
    pub id: u32,
    pub start: u64,
}

enum Holding {
    Members,
    Rows(RowsOfAStream),
}

struct Holder<'o> {
    window: StreamWindow<'o>,
    read: StreamRead,
    holding: Holding,
}

pub struct ObjectMembers<'o> {
    holders: ChargedList<Holder<'o>>,
    members: ChargedList<Member>,
    counts: ChargedList<CountOfAMember>,
    given_by_heads: NumbersMet,
    listed: ChargedList<ListedObject>,
    sought_from: u64,
    is_sought_in_order: bool,
    sought: Sought,
    one_is_unknown: bool,
    an_lzw_stream_is_left_encoded: bool,
    last_read: Option<(usize, DoubtfulReading<DocumentBytes<'o>>)>,
    failure: Option<ModuleError>,
}

struct HeadsAlone<'h, 'o> {
    text: &'h RationedText<'h, DocumentBytes<'o>>,
    heads: &'h ObjectHeads,
    asked_for: &'h RefCell<Vec<u32>>,
}

impl NumberedObjects for HeadsAlone<'_, '_> {
    fn each_value(&self, number: u32, read: &mut dyn FnMut(&dyn Searchable, u64)) -> WereAllFound {
        self.is_asked_for(number);
        let Ok(heads) = self.heads.numbered(number) else {
            return WereAllFound::No;
        };
        for head in heads {
            read(self.text, head.start);
        }
        if self.text.refused() {
            WereAllFound::No
        } else {
            WereAllFound::Yes
        }
    }

    fn each_count(&self, number: u32, take: &mut dyn FnMut(Option<u64>)) -> WereAllFound {
        self.is_asked_for(number);
        for head in self.heads.numbered(number).into_iter().flatten() {
            take(count_held_at(self.text, head.start));
        }
        WereAllFound::Yes
    }
}

impl HeadsAlone<'_, '_> {
    fn is_asked_for(&self, number: u32) {
        let mut asked_for = self.asked_for.borrow_mut();
        if !asked_for.contains(&number) {
            asked_for.push(number);
        }
    }
}

pub struct DocumentSearched<'d, 'o> {
    pub document: &'d DocumentBytes<'o>,
    pub ration: &'d Ration,
    pub header: u64,
    pub heads: &'d ObjectHeads,
}

impl<'o> ObjectMembers<'o> {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            holders: ChargedList::within(memory),
            members: ChargedList::within(memory),
            counts: ChargedList::within(memory),
            given_by_heads: NumbersMet::within(memory),
            listed: ChargedList::within(memory),
            sought_from: 0,
            is_sought_in_order: true,
            sought: Sought::default(),
            one_is_unknown: false,
            an_lzw_stream_is_left_encoded: false,
            last_read: None,
            failure: None,
        }
    }

    pub const fn left_an_lzw_stream_encoded(&self) -> bool {
        self.an_lzw_stream_is_left_encoded
    }

    pub fn failure_taken(&mut self) -> Result<(), ModuleError> {
        self.failure.take().map_or(Ok(()), Err)
    }

    pub fn let_go_of_the_pages_read(&self) {
        if let Some((_, reading)) = &self.last_read {
            let (text, _) = reading.read_with_its_doubt();
            text.let_go_of_its_pages();
        }
    }

    const fn were_all_found(&self) -> WereAllFound {
        WereAllFound::unless(self.one_is_unknown)
    }

    pub const fn a_head_is_passed_over(&mut self) {
        self.is_sought_in_order = false;
    }

    pub fn held_by_an_object_read(
        &mut self,
        id: u32,
        start: u64,
        follows: &WhatFollows,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
    ) {
        if self.sought.holders || !self.is_sought_in_order || start < self.sought_from {
            return;
        }
        self.sought_from = start.saturating_add(1);
        if let WhatFollows::AStreamReadByEachClaimant(readings) = follows {
            self.held_by_each(id, start, readings, searched, surroundings);
        }
    }

    fn held_by_each(
        &mut self,
        id: u32,
        start: u64,
        readings: &[StreamRead],
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
    ) {
        for read in readings {
            let dictionary = &read.dictionary;
            if !holds_members_or_rows(read) {
                continue;
            }
            let beside_it = dictionary.bytes_held_beside_it();
            let window =
                StreamWindow::new(searched.document.object().clone(), read.start, read.length)
                    .inflated_with(searched.document.kept_inflater());
            let held = if dictionary.gives_the_first_member {
                window_deciphered(window, surroundings.decryption, dictionary, id)
                    .map(|window| (window, Holding::Members))
            } else {
                {
                    let text = RationedText::new(searched.document, searched.ration);
                    rows_laid_out_by(&text, start).map(|rows| (window, Holding::Rows(rows)))
                }
            };
            self.one_is_unknown |= !held.is_some_and(|(window, holding)| {
                self.holders.holds_beside_its_items(beside_it)
                    && self.holders.pushed(Holder {
                        window,
                        read: read.clone(),
                        holding,
                    })
            });
        }
    }

    pub fn attached_files_are_sought(
        &mut self,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
        attached: &mut NumbersMet,
    ) -> Result<WereAllFound, ModuleError> {
        if std::mem::replace(&mut self.sought.attached_files, true) {
            return Ok(self.were_all_found());
        }
        self.holders_are_sought(searched, surroundings);
        let text = RationedText::new(searched.document, searched.ration);
        each_attached_file_named_in(&text, &mut |number| attached.meet(number));
        for holder in 0..self.holders.len() {
            self.files_attached_are_read_in(holder, searched, surroundings, attached)?;
        }
        Ok(self.were_all_found())
    }

    pub fn are_all_sought(
        &mut self,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
    ) -> Result<WereAllFound, ModuleError> {
        if std::mem::replace(&mut self.sought.members, true) {
            return Ok(self.were_all_found());
        }
        self.holders_are_sought(searched, surroundings);
        for holder in 0..self.holders.len() {
            self.members_are_read_in(holder, searched, surroundings)?;
        }
        let text = RationedText::new(searched.document, searched.ration);
        let had_room = each_row_of_a_table(&text, &mut |row| {
            object_listed_by(row, searched, &mut self.listed)
        });
        self.one_is_unknown |= !had_room;
        self.members.sort_by_key(|member| member.number);
        self.counts.sort_by_key(|member| member.number);
        self.listed.sort_by_key(|listed| listed.number);
        self.one_is_unknown |= self.given_by_heads.one_was_refused();
        while let Some(number) = self.given_by_heads.next_to_be_followed() {
            self.one_is_unknown |=
                !self.numbered(number).is_empty() || self.listed_as(number).next().is_some();
        }
        Ok(self.were_all_found())
    }

    fn holders_are_sought(
        &mut self,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
    ) {
        let were_sought = std::mem::replace(&mut self.sought.holders, true);
        if !were_sought && may_hold_members_or_rows(searched.document) {
            self.seek_in_the_heads_left(searched, surroundings);
        }
    }

    fn seek_in_the_heads_left(
        &mut self,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
    ) {
        let text = RationedText::new(searched.document, searched.ration);
        let asked_for = RefCell::new(Vec::new());
        let numbered = HeadsAlone {
            text: &text,
            heads: searched.heads,
            asked_for: &asked_for,
        };
        let mut reader = ObjectReader::of(surroundings.context.content_switches().lzw_streams);
        let heads = searched.heads.heads();
        let from = heads.partition_point(|head| head.start < self.sought_from);
        for (position, head) in heads.iter().enumerate().skip(from) {
            if text.refused() {
                self.one_is_unknown = true;
                return;
            }
            let next_object = heads
                .get(position.saturating_add(1))
                .map_or_else(|| Searchable::length(&text), |next| next.start);
            let read = reader.read(
                &text,
                head.start,
                &Neighbours {
                    next_object,
                    numbered: &numbered,
                },
            );
            self.an_lzw_stream_is_left_encoded |= reader.left_an_lzw_stream_encoded();
            let asked_for = asked_for.take();
            if let WhatFollows::AStreamReadByEachClaimant(readings) = &read.follows {
                if readings.iter().any(holds_members_or_rows) {
                    for number in asked_for {
                        self.given_by_heads.meet(number);
                    }
                }
                self.held_by_each(id_of(head), head.start, readings, searched, surroundings);
            }
        }
    }

    fn files_attached_are_read_in(
        &mut self,
        holder: usize,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
        attached: &mut NumbersMet,
    ) -> Result<(), ModuleError> {
        let holds_members = |holder: &Holder<'_>| matches!(holder.holding, Holding::Members);
        if !self
            .holders
            .as_slice()
            .get(holder)
            .is_some_and(holds_members)
        {
            return Ok(());
        }
        self.is_read(holder, searched, surroundings);
        let Some(text) = text_of(self.last_read.as_ref(), &mut self.one_is_unknown) else {
            return Ok(());
        };
        searched.ration.grown_by_a_text_of(Searchable::length(text));
        let rationed = RationedText::new(text, searched.ration);
        each_attached_file_named_in(&rationed, &mut |number| attached.meet(number));
        Ok(text.take_failure()?)
    }

    fn members_are_read_in(
        &mut self,
        holder: usize,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
    ) -> Result<(), ModuleError> {
        self.is_read(holder, searched, surroundings);
        let (Some(held), Some(text)) = (
            self.holders.as_slice().get(holder),
            text_of(self.last_read.as_ref(), &mut self.one_is_unknown),
        ) else {
            return Ok(());
        };
        searched.ration.grown_by_a_text_of(Searchable::length(text));
        let had_room = match &held.holding {
            Holding::Members => {
                let first_at = &held.read.dictionary.first_members_at;
                let text = RationedText::new(text, searched.ration);
                !first_at.is_empty()
                    && first_at.iter().all(|first| {
                        each_member_listed(&text, *first, &mut |MemberAt { number, at }| {
                            text.count_an_object_read();
                            let count = count_held_at(&text, at);
                            let (Ok(holder), Ok(at)) = (u32::try_from(holder), u32::try_from(at))
                            else {
                                return false;
                            };
                            !text.refused()
                                && self.members.pushed(Member { number, holder, at })
                                && count.is_none_or(|count| {
                                    self.counts.pushed(CountOfAMember { number, count })
                                })
                        })
                    })
            }
            Holding::Rows(rows) => {
                let document = RationedText::new(searched.document, searched.ration);
                rows.each(&document, text, &mut |row| {
                    searched.ration.covers(BYTES_COUNTED_FOR_A_ROW)
                        && object_listed_by(row, searched, &mut self.listed)
                })
            }
        };
        self.one_is_unknown |= !had_room;
        Ok(text.take_failure()?)
    }

    fn is_read(
        &mut self,
        holder: usize,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
    ) {
        if self
            .last_read
            .as_ref()
            .is_some_and(|(read, _)| *read == holder)
        {
            return;
        }
        self.last_read = None;
        let (Some(held), Some(work)) = (
            self.holders.as_slice().get(holder),
            surroundings.context.work_beyond_the_reference(),
        ) else {
            return;
        };
        let window = &held.window;
        if !searched.ration.covers(window.length) {
            return;
        }
        let read = match read_as_the_format_defines(window, &held.read, surroundings.context) {
            Ok(read) => read,
            Err(failure) => {
                self.failure.get_or_insert(failure);
                return;
            }
        };
        let text = read.bytes.holding(|bytes| match bytes {
            BytesRead::AsStored { offset, length } => window.document.window(offset, length),
            BytesRead::Decoded(decoded) => work
                .charge_bytes_within_the_budget(ByteWork::PassedBetweenPdfFilters, decoded.length())
                .is_ok()
                .then(|| Object::kept(decoded, work)),
            BytesRead::Nothing => None,
        });
        self.last_read = text
            .and_then(|text| text.holding(|text| Some(DocumentBytes::new(text))))
            .map(|text| (holder, text));
    }

    fn numbered(&self, number: u32) -> std::ops::Range<usize> {
        let members = self.members.as_slice();
        members.partition_point(|member| member.number < number)
            ..members.partition_point(|member| member.number <= number)
    }

    pub fn each_value(
        &mut self,
        number: u32,
        searched: &DocumentSearched<'_, 'o>,
        surroundings: &Surroundings<'_>,
        read: &mut dyn FnMut(&dyn Searchable, u64),
    ) -> Result<WereAllFound, ModuleError> {
        for index in self.numbered(number) {
            let Some(member) = self.members.as_slice().get(index).copied() else {
                continue;
            };
            let Ok(holder) = usize::try_from(member.holder) else {
                self.one_is_unknown = true;
                continue;
            };
            self.is_read(holder, searched, surroundings);
            let Some(text) = text_of(self.last_read.as_ref(), &mut self.one_is_unknown) else {
                continue;
            };
            let rationed = RationedText::new(text, searched.ration);
            rationed.count_an_object_read();
            read(&rationed, u64::from(member.at));
            text.take_failure()?;
        }
        Ok(self.were_all_found())
    }

    pub fn each_listed(&self, number: u32, take: &mut dyn FnMut(&ListedObject)) -> WereAllFound {
        self.listed_as(number).for_each(take);
        self.were_all_found()
    }

    fn listed_as(&self, number: u32) -> impl Iterator<Item = &ListedObject> {
        let listed = self.listed.as_slice();
        listed
            .get(listed.partition_point(|listed| listed.number < number)..)
            .unwrap_or_default()
            .iter()
            .take_while(move |listed| listed.number == number)
    }

    pub fn each_count(
        &self,
        number: u32,
        text: &dyn Searchable,
        take: &mut dyn FnMut(Option<u64>),
    ) -> WereAllFound {
        let counts = self.counts.as_slice();
        let mut without_a_count = self.numbered(number).len();
        for member in counts
            .get(counts.partition_point(|member| member.number < number)..)
            .unwrap_or_default()
            .iter()
            .take_while(|member| member.number == number)
        {
            text.count_bytes_examined(1);
            if text.refused() {
                return WereAllFound::No;
            }
            take(Some(member.count));
            without_a_count = without_a_count.saturating_sub(1);
        }
        if without_a_count > 0 {
            take(None);
        }
        self.were_all_found()
    }
}

fn text_of<'t, 'o>(
    last_read: Option<&'t (usize, DoubtfulReading<DocumentBytes<'o>>)>,
    one_is_unknown: &mut bool,
) -> Option<&'t DocumentBytes<'o>> {
    let read = last_read.map(|(_, reading)| reading.read_with_its_doubt());
    *one_is_unknown |= read.is_none_or(|(_, doubt)| doubt.is_some());
    read.map(|(text, _)| text)
}

fn holds_members_or_rows(read: &StreamRead) -> bool {
    read.dictionary.gives_the_first_member || read.dictionary.lays_out_rows
}

fn object_listed_by(
    row: ListedAt,
    searched: &DocumentSearched<'_, '_>,
    listed: &mut ChargedList<ListedObject>,
) -> bool {
    let text = RationedText::new(searched.document, searched.ration);
    let number = lowest_bits_of(row.number);
    let offsets = [
        Some(row.offset),
        row.offset
            .checked_sub(searched.header)
            .filter(|_| searched.header > 0),
    ];
    text.count_an_object_read();
    let starts = offsets.map(|offset| {
        offset.and_then(|at| {
            value_of_the_object_at(&text, at)
                .or_else(|| searched.heads.next_after(at).map(|head| head.start))
        })
    });
    let is_found_by_its_head = starts
        .iter()
        .flatten()
        .filter_map(|start| searched.heads.whose_value_starts_at(*start))
        .any(|head| head.number == number);
    is_found_by_its_head
        || starts.into_iter().flatten().all(|start| {
            listed.pushed(ListedObject {
                number,
                id: object_id(row.number, 0),
                start,
            })
        }) && !text.refused()
}

pub fn id_of(head: &Head) -> u32 {
    object_id(u64::from(head.number), u64::from(head.generation))
}
