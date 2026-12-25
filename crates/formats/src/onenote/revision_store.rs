use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Cursor, Read, Unread, room_was_found};
use crate::onenote::contents::Contents;
use crate::onenote::file_data::{Marks, file_data_at};
use crate::onenote::object_space::{charge_a_look_up, charge_an_ordering};
use crate::onenote::property_sets::PropertySets;
use crate::onenote::record::{NamedBy, ReadOfIt, Record, Stretch, from_to};

const TRANSACTIONS_AT: u64 = 96;
const HASHED_CHUNKS_AT: u64 = 148;
const LOG_AT: u64 = 160;
const ROOT_LIST_AT: u64 = 172;
const EXPECTED_LENGTH_AT: u64 = 196;
const HEADER_LENGTH: u64 = 1024;
const END_OF_THE_HEADERS_FIELDS: u64 = 296;
const LIST_MAGIC: u64 = 0xa456_7ab1_f5f7_f4c4;
const LIST_FOOTER: u64 = 0x8bc2_15c3_8233_ba4b;
const LIST_HEADER_LENGTH: u64 = 16;
const LIST_END_LENGTH: u64 = 20;
const NEXT_REFERENCE_LENGTH: u64 = 12;
const LENGTH_OF_AN_ENTRY: u64 = 8;
const LENGTH_OF_A_NODES_HEADER: u64 = 4;
const END_OF_A_TRANSACTION: u32 = 1;
const END_OF_A_FRAGMENT: u32 = 0xff;
const FILE_DATA: u32 = 0x094;
const ENCRYPTION_KEY: u32 = 0x07c;
const COUNTS_OF_REFERENCES: u32 = 0x084;
const REFERS_TO_DATA: u32 = 1;
const REFERS_TO_A_LIST: u32 = 2;
const BYTES_NOTED_BY_A_WORD: u64 = 8 * 64;
const UNITS_FOR_A_NODE: u64 = 4;
const UNITS_FOR_A_FRAGMENT: u64 = 16;
const WORDS_CLEARED_FOR_A_UNIT: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Chunk {
    start: u64,
    length: u64,
}

impl Chunk {
    const fn is_nowhere(self) -> bool {
        self.length == 0 || self.start == u64::MAX
    }

    const fn named(self, named: NamedBy) -> Stretch {
        Stretch {
            window: self.window(),
            named,
        }
    }

    const fn window(self) -> ObjectWindow {
        ObjectWindow {
            offset: self.start,
            length: self.length,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    list: u32,
    fragment: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Fragment {
    chunk: Chunk,
    continues: Option<Place>,
}

#[derive(Debug, Clone, Copy)]
struct Waiting {
    fragment: Fragment,
    nodes_before: u32,
    named: NamedBy,
}

#[derive(Debug, Clone, Copy)]
struct Referred {
    chunk: Chunk,
    named: NamedBy,
}

struct Committed {
    list: u32,
    nodes: u32,
}

struct Entry {
    list: u32,
    log: u32,
    at: u64,
}

struct ReadAsLists(ChargedList<u64>);

impl ReadAsLists {
    fn nothing_of(object: &Object<'_>, memory: &BoundedMemory) -> Read<Self> {
        let words = object.length().div_ceil(BYTES_NOTED_BY_A_WORD);
        object
            .work()
            .charge_within_the_budget(words.div_ceil(WORDS_CLEARED_FOR_A_UNIT))?;
        let mut noted = ChargedList::within(memory);
        for _ in 0..words {
            room_was_found(noted.pushed(0))?;
        }
        Ok(Self(noted))
    }

    fn were_free(&mut self, object: &Object<'_>, chunk: Chunk) -> Read<bool> {
        let end = chunk.window().end() >> 3;
        let mut at = chunk.start.div_ceil(8);
        if at >= end {
            return Ok(false);
        }
        while at < end {
            object.work().charge_within_the_budget(1)?;
            let bit = at & 63;
            let bits = end.saturating_sub(at).min(64u64.saturating_sub(bit));
            let wanted = u64::MAX >> 64u64.saturating_sub(bits) << bit;
            let Some(noted) = usize::try_from(at >> 6)
                .ok()
                .and_then(|word| self.0.get_mut(word))
            else {
                return Ok(false);
            };
            if *noted & wanted != 0 {
                return Ok(false);
            }
            *noted |= wanted;
            at = at.saturating_add(bits);
        }
        Ok(true)
    }
}

struct Lists<'a, 'o> {
    object: &'a Object<'o>,
    read: ReadAsLists,
    record: Record,
    committed: ChargedList<Committed>,
    logs: ChargedList<Chunk>,
    entries: ChargedList<Entry>,
    identities_read: ChargedList<u32>,
    waiting: ChargedList<Waiting>,
    left_behind: ChargedList<Waiting>,
    begun: ChargedList<Fragment>,
    met_again: ChargedList<Fragment>,
    files: ChargedList<Referred>,
    properties: ChargedList<Referred>,
}

pub fn read_its_contents(
    object: &Object<'_>,
    memory: &BoundedMemory,
    contents: &mut Contents,
) -> Read<()> {
    let mut lists = Lists {
        object,
        read: ReadAsLists::nothing_of(object, memory)?,
        record: Record::within(memory),
        committed: ChargedList::within(memory),
        logs: ChargedList::within(memory),
        entries: ChargedList::within(memory),
        identities_read: ChargedList::within(memory),
        waiting: ChargedList::within(memory),
        left_behind: ChargedList::within(memory),
        begun: ChargedList::within(memory),
        met_again: ChargedList::within(memory),
        files: ChargedList::within(memory),
        properties: ChargedList::within(memory),
    };
    lists.record.enters(
        Stretch {
            window: from_to(0, HEADER_LENGTH.min(object.length())),
            named: NamedBy::TheSection,
        },
        ReadOfIt::This(from_to(0, END_OF_THE_HEADERS_FIELDS)),
    )?;
    contents.damaged |= was_damaged(lists.read_the_log())?;
    for (at, every_section_has_it) in [(HASHED_CHUNKS_AT, false), (ROOT_LIST_AT, true)] {
        match whole_chunk(&mut Cursor::between(object, at, u64::MAX)) {
            Ok(chunk) if chunk.is_nowhere() => contents.damaged |= every_section_has_it,
            Ok(chunk) => lists.names_a_list(chunk, NamedBy::TheSection)?,
            read => contents.damaged |= was_damaged(read.map(|_| ()))?,
        }
    }
    while let Some(waiting) = lists.waiting.pop().or_else(|| lists.left_behind.pop()) {
        let damaged = was_damaged(lists.read_a_fragment(&waiting, contents))?;
        contents.damaged |= damaged && waiting.named == NamedBy::TheSection;
    }
    contents.damaged |= !lists.each_met_again_is_the_same_list()?;
    lists.account_for_the_entries_of_lists_read()?;
    lists.read_properties(memory, contents)?;
    lists.hand_on_files(contents)?;
    search_for_what_no_list_names(object, &mut lists.record, contents)?;
    name_the_end_it_expects(object, &mut lists.record, contents)?;
    let all_of_it = from_to(0, object.length());
    lists.record.hand_on_the_rest(object, all_of_it, contents)
}

fn was_damaged(read: Read<()>) -> Read<bool> {
    match read {
        Ok(()) => Ok(false),
        Err(
            Unread::NotAsTheFormatHasIt
            | Unread::LeavesTheReferenceWithoutAnAnswer
            | Unread::TheSameTooOften,
        ) => Ok(true),
        Err(unread @ (Unread::Input(_) | Unread::NoRoom)) => Err(unread),
    }
}

fn whole_chunk(cursor: &mut Cursor<'_, '_>) -> Read<Chunk> {
    Ok(Chunk {
        start: cursor.u64()?,
        length: u64::from(cursor.u32()?),
    })
}

fn chunk_of_a_node(node: &mut Cursor<'_, '_>, header: u32) -> Read<Chunk> {
    let start = match header >> 23 & 0b11 {
        0 => node.u64()?,
        1 => match node.u32()? {
            u32::MAX => u64::MAX,
            start => u64::from(start),
        },
        2 => u64::from(node.u16()?) << 3,
        _ => u64::from(node.u32()?) << 3,
    };
    let length = match header >> 25 & 0b11 {
        0 => u64::from(node.u32()?),
        1 => node.u64()?,
        2 => u64::from(node.u8()?) << 3,
        _ => u64::from(node.u16()?) << 3,
    };
    Ok(Chunk { start, length })
}

fn as_the_format_has_it(it_is: bool) -> Read<()> {
    if it_is {
        Ok(())
    } else {
        Err(Unread::NotAsTheFormatHasIt)
    }
}

impl Lists<'_, '_> {
    fn names_a_list(&mut self, chunk: Chunk, named: NamedBy) -> Read<()> {
        self.record.enters(chunk.named(named), ReadOfIt::Nothing)?;
        self.waits(Waiting {
            fragment: Fragment {
                chunk,
                continues: None,
            },
            nodes_before: 0,
            named,
        })
    }

    fn waits(&mut self, waiting: Waiting) -> Read<()> {
        room_was_found(if waiting.named == NamedBy::TheSection {
            self.waiting.pushed(waiting)
        } else {
            self.left_behind.pushed(waiting)
        })
    }

    fn read_the_log(&mut self) -> Read<()> {
        let object = self.object;
        let mut transactions_left = Cursor::between(object, TRANSACTIONS_AT, u64::MAX).u32()?;
        let mut chunk = whole_chunk(&mut Cursor::between(object, LOG_AT, u64::MAX))?;
        let mut read = Ok(());
        while transactions_left > 0 {
            read = self
                .read_a_fragment_of_the_log(chunk, &mut transactions_left)
                .map(|next| chunk = next);
            if read.is_err() {
                break;
            }
        }
        charge_an_ordering(&object.work(), self.committed.len())?;
        self.committed.sort_by_key(|committed| committed.list);
        self.committed.join_neighbours(|before, next| {
            let again = before.list == next.list;
            if again {
                before.nodes = next.nodes;
            }
            again
        });
        read
    }

    fn read_a_fragment_of_the_log(
        &mut self,
        chunk: Chunk,
        transactions_left: &mut u32,
    ) -> Read<Chunk> {
        let object = self.object;
        let window = chunk.window();
        as_the_format_has_it(!chunk.is_nowhere())?;
        let part = chunk.named(NamedBy::TheSection);
        self.record.enters(part, ReadOfIt::Nothing)?;
        as_the_format_has_it(
            window.length >= NEXT_REFERENCE_LENGTH && window.end() <= object.length(),
        )?;
        as_the_format_has_it(self.read.were_free(object, chunk)?)?;
        let logged_in = u32::try_from(self.logs.len()).unwrap_or(u32::MAX);
        room_was_found(self.logs.pushed(chunk))?;
        let end_of_the_entries = window.end().saturating_sub(NEXT_REFERENCE_LENGTH);
        let mut log = Cursor::between(object, chunk.start, end_of_the_entries);
        while *transactions_left > 0 && log.left() >= LENGTH_OF_AN_ENTRY {
            let at = log.at();
            let list = log.u32()?;
            let nodes = log.u32()?;
            if list == END_OF_A_TRANSACTION {
                *transactions_left = transactions_left.saturating_sub(1);
                self.record
                    .enters(part, ReadOfIt::This(from_to(at, log.at())))?;
            } else {
                room_was_found(self.entries.pushed(Entry {
                    list,
                    log: logged_in,
                    at,
                }))?;
                room_was_found(self.committed.pushed(Committed { list, nodes }))?;
            }
        }
        self.record.enters(
            part,
            ReadOfIt::This(from_to(end_of_the_entries, window.end())),
        )?;
        whole_chunk(&mut Cursor::between(
            object,
            end_of_the_entries,
            window.end(),
        ))
    }

    fn committed_nodes(&self, list: u32) -> Read<u32> {
        charge_a_look_up(&self.object.work(), self.committed.len())?;
        let committed = self.committed.as_slice();
        Ok(committed
            .binary_search_by_key(&list, |committed| committed.list)
            .ok()
            .and_then(|at| committed.get(at))
            .map_or(u32::MAX, |committed| committed.nodes))
    }

    fn read_a_fragment(&mut self, waiting: &Waiting, contents: &mut Contents) -> Read<()> {
        let object = self.object;
        let chunk = waiting.fragment.chunk;
        let end = chunk.window().end();
        as_the_format_has_it(
            chunk.length >= LIST_HEADER_LENGTH.saturating_add(LIST_END_LENGTH)
                && end <= object.length(),
        )?;
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_FRAGMENT)?;
        if !self.read.were_free(object, chunk)? {
            return room_was_found(
                waiting.named != NamedBy::TheSection || self.met_again.pushed(waiting.fragment),
            );
        }
        let part = chunk.named(waiting.named);
        room_was_found(self.begun.pushed(waiting.fragment))?;
        let mut header = Cursor::between(object, chunk.start, end);
        as_the_format_has_it(header.u64()? == LIST_MAGIC)?;
        let here = Place {
            list: header.u32()?,
            fragment: header.u32()?,
        };
        self.record
            .enters(part, ReadOfIt::This(from_to(chunk.start, header.at())))?;
        room_was_found(self.identities_read.pushed(here.list))?;
        let end_of_the_nodes = end.saturating_sub(LIST_END_LENGTH);
        let mut after_the_nodes = Cursor::between(object, end_of_the_nodes, end);
        let next = whole_chunk(&mut after_the_nodes)?;
        let ends_as_a_fragment = after_the_nodes.u64()? == LIST_FOOTER;
        let in_use = self.committed_nodes(here.list)?;
        let mut nodes = Nodes {
            left: Cursor::between(object, header.at(), end_of_the_nodes),
            read: waiting.nodes_before,
            in_use: if waiting.named == NamedBy::TheSection {
                in_use
            } else {
                0
            },
            part,
        };
        let read = self.read_nodes(&mut nodes, contents);
        let all_are_nodes = !was_damaged(read)?;
        let met = nodes.read >= in_use || in_use == u32::MAX && next.is_nowhere();
        if ends_as_a_fragment {
            self.record
                .enters(part, ReadOfIt::This(from_to(end_of_the_nodes, end)))?;
        }
        if !next.is_nowhere() {
            let named = if met {
                NamedBy::WhatASaveLeftBehind
            } else {
                waiting.named
            };
            self.record.enters(next.named(named), ReadOfIt::Nothing)?;
            self.waits(Waiting {
                fragment: Fragment {
                    chunk: next,
                    continues: Some(here),
                },
                nodes_before: nodes.read,
                named,
            })?;
        }
        as_the_format_has_it(
            ends_as_a_fragment
                && waiting.fragment.is_continued_by(here)
                && (nodes.read >= in_use || all_are_nodes && (met || !next.is_nowhere())),
        )
    }

    fn read_nodes(&mut self, nodes: &mut Nodes<'_, '_>, contents: &mut Contents) -> Read<()> {
        while nodes.left.left() >= LENGTH_OF_A_NODES_HEADER {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_NODE)?;
            let at = nodes.left.at();
            let header = nodes.left.u32()?;
            let id = header & 0x3ff;
            if id == END_OF_A_FRAGMENT {
                self.record
                    .enters(nodes.part, ReadOfIt::This(from_to(at, nodes.left.at())))?;
            }
            if id == 0 || id == END_OF_A_FRAGMENT {
                break;
            }
            let end = at.saturating_add(u64::from(header >> 10 & 0x1fff));
            as_the_format_has_it(
                end >= nodes.left.at() && end.saturating_sub(nodes.left.at()) <= nodes.left.left(),
            )?;
            let mut node = Cursor::between(self.object, nodes.left.at(), end);
            let named = if nodes.read < nodes.in_use {
                NamedBy::TheSection
            } else {
                NamedBy::WhatASaveLeftBehind
            };
            self.read_a_node((id, header), named, &mut node, contents)?;
            let mut reading = self.record.reading(nodes.part);
            reading.read(from_to(at, node.at()))?;
            contents.hold_a_field(self.object, from_to(node.at(), end), &mut reading)?;
            nodes.left.go_to(end);
            nodes.read = nodes.read.saturating_add(1);
        }
        Ok(())
    }

    fn read_a_node(
        &mut self,
        (id, header): (u32, u32),
        named: NamedBy,
        node: &mut Cursor<'_, '_>,
        contents: &mut Contents,
    ) -> Read<()> {
        contents.encrypted |= id == ENCRYPTION_KEY;
        let refers_to = header >> 27 & 0xf;
        if refers_to != REFERS_TO_A_LIST && (refers_to != REFERS_TO_DATA || id == ENCRYPTION_KEY) {
            return Ok(());
        }
        let chunk = chunk_of_a_node(node, header)?;
        if chunk.is_nowhere() {
            return Ok(());
        }
        if refers_to == REFERS_TO_A_LIST {
            return self.names_a_list(chunk, named);
        }
        let referred = Referred { chunk, named };
        match id {
            FILE_DATA => room_was_found(self.files.pushed(referred)),
            COUNTS_OF_REFERENCES => self.record.enters(chunk.named(named), ReadOfIt::Nothing),
            _ => room_was_found(self.properties.pushed(referred)),
        }
    }

    fn each_met_again_is_the_same_list(&mut self) -> Read<bool> {
        let work = self.object.work();
        charge_an_ordering(&work, self.begun.len())?;
        self.begun.sort_by_key(|fragment| *fragment);
        for fragment in self.met_again.as_slice() {
            charge_a_look_up(&work, self.begun.len())?;
            if fragment.continues.is_some()
                || self.begun.as_slice().binary_search(fragment).is_err()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn account_for_the_entries_of_lists_read(&mut self) -> Read<()> {
        let work = self.object.work();
        charge_an_ordering(&work, self.identities_read.len())?;
        self.identities_read.sort_by_key(|list| *list);
        for entry in self.entries.as_slice() {
            charge_a_look_up(&work, self.identities_read.len())?;
            if self
                .identities_read
                .as_slice()
                .binary_search(&entry.list)
                .is_ok()
            {
                let logged_in = usize::try_from(entry.log)
                    .ok()
                    .and_then(|log| self.logs.as_slice().get(log));
                if let Some(log) = logged_in {
                    self.record.enters(
                        log.named(NamedBy::TheSection),
                        ReadOfIt::This(from_to(
                            entry.at,
                            entry.at.saturating_add(LENGTH_OF_AN_ENTRY),
                        )),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn read_properties(&mut self, memory: &BoundedMemory, contents: &mut Contents) -> Read<()> {
        charge_an_ordering(&self.object.work(), self.properties.len())?;
        self.properties.sort_by_key(|Referred { chunk, named }| {
            (*named, chunk.start, std::cmp::Reverse(chunk.length))
        });
        let mut sets = PropertySets::within(memory);
        let mut read_up_to = 0;
        let mut read_for = NamedBy::TheSection;
        for Referred { chunk, named } in self.properties.as_slice() {
            if *named != read_for {
                read_for = *named;
                read_up_to = 0;
            }
            let end = chunk.window().end().min(self.object.length());
            self.record.enters(chunk.named(*named), ReadOfIt::Nothing)?;
            if chunk.start >= read_up_to && end > chunk.start {
                let stretch = Stretch {
                    window: from_to(chunk.start, end),
                    named: *named,
                };
                contents.read_properties(self.object, stretch, &mut sets, &mut self.record)?;
                read_up_to = end;
            }
        }
        Ok(())
    }

    fn hand_on_files(&mut self, contents: &mut Contents) -> Read<()> {
        let object = self.object;
        charge_an_ordering(&object.work(), self.files.len())?;
        self.files.sort_by_key(|file| file.chunk.start);
        let mut handed_on = 0u64;
        let mut before = None;
        for Referred { chunk, named } in self.files.as_slice() {
            let named = *named;

            let found = file_data_at(object, chunk.start)?;
            let window = match &found {
                Some(found) => found.whole_in(object)?,
                None => None,
            };
            let (Some(found), Some(window)) = (found, window) else {
                contents.damaged |= named == NamedBy::TheSection;
                self.record.enters(chunk.named(named), ReadOfIt::Nothing)?;
                continue;
            };
            let stretch = Stretch {
                window: from_to(chunk.start, chunk.window().end().max(found.end())),
                named,
            };
            self.record
                .enters(stretch, ReadOfIt::This(from_to(chunk.start, found.end())))?;
            if before.replace(chunk.start) == Some(chunk.start) {
                continue;
            }
            handed_on = handed_on.saturating_add(window.length);
            if handed_on > object.length() {
                contents.damaged = true;
                continue;
            }
            contents.hold(window)?;
        }
        Ok(())
    }
}

impl Fragment {
    fn is_continued_by(&self, here: Place) -> bool {
        self.continues.map_or(here.fragment == 0, |before| {
            here.list == before.list && here.fragment == before.fragment.saturating_add(1)
        })
    }
}

struct Nodes<'a, 'o> {
    left: Cursor<'a, 'o>,
    read: u32,
    in_use: u32,
    part: Stretch,
}

fn search_for_what_no_list_names(
    object: &Object<'_>,
    record: &mut Record,
    contents: &mut Contents,
) -> Read<()> {
    let mut marks = Marks::none_read();
    let mut next = marks.next(object, 0)?;
    while let Some(mark) = next {
        let Some(found) = file_data_at(object, mark)? else {
            break;
        };
        if let Some(window) = found.whole_in(object)? {
            contents.hold(window)?;
            record.enters(found_by_its_mark(mark, found.end()), ReadOfIt::All)?;
            next = marks.next(object, window.end())?;
            continue;
        }
        contents.damaged = true;
        next = marks.next(object, found.data_at)?;
        let end = found
            .data_at
            .saturating_add(found.declared)
            .min(next.unwrap_or(object.length()));
        contents.hold(from_to(found.data_at, end))?;
        record.enters(found_by_its_mark(mark, end), ReadOfIt::All)?;
    }
    Ok(())
}

const fn found_by_its_mark(mark: u64, end: u64) -> Stretch {
    Stretch {
        window: from_to(mark, end),
        named: NamedBy::AMarkAlone,
    }
}

fn name_the_end_it_expects(
    object: &Object<'_>,
    record: &mut Record,
    contents: &mut Contents,
) -> Read<()> {
    let mut expected = Cursor::between(object, EXPECTED_LENGTH_AT, u64::MAX);
    if expected.left() < 8 {
        contents.damaged = true;
        return Ok(());
    }
    let expected = expected.u64()?.max(HEADER_LENGTH);
    contents.damaged |= expected > object.length();
    if expected < object.length() {
        let past_it = Stretch {
            window: from_to(expected, object.length()),
            named: NamedBy::TheSection,
        };
        record.enters(past_it, ReadOfIt::Nothing)?;
    }
    Ok(())
}
