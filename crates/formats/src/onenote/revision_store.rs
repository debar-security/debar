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

const TRANSACTIONS_AT: u64 = 96;
const LOG_AT: u64 = 160;
const ROOT_LIST_AT: u64 = 172;
const EXPECTED_LENGTH_AT: u64 = 196;
const HEADER_LENGTH: u64 = 1024;
const LIST_MAGIC: u64 = 0xa456_7ab1_f5f7_f4c4;
const LIST_FOOTER: u64 = 0x8bc2_15c3_8233_ba4b;
const LIST_HEADER_LENGTH: u64 = 16;
const LIST_END_LENGTH: u64 = 20;
const NEXT_REFERENCE_LENGTH: u64 = 12;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Chunk {
    start: u64,
    length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldsProperties {
    Yes,
    No,
}

#[derive(Debug, Clone, Copy)]
struct OfAnObject {
    chunk: Chunk,
    holds_properties: HoldsProperties,
}

impl Chunk {
    const fn is_nowhere(self) -> bool {
        self.length == 0 || self.start == u64::MAX
    }
}

struct Fragment {
    chunk: Chunk,
    nodes_before: u32,
}

struct Committed {
    list: u32,
    nodes: u32,
}

struct AlreadyRead(ChargedList<u64>);

impl AlreadyRead {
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

    fn already(&mut self, at: u64) -> bool {
        let word = at
            .checked_div(BYTES_NOTED_BY_A_WORD)
            .and_then(|word| usize::try_from(word).ok());
        let bit = 1u64 << (at >> 3 & 63);
        word.and_then(|word| self.0.get_mut(word))
            .is_none_or(|noted| {
                let before = *noted;
                *noted |= bit;
                before & bit != 0
            })
    }
}

struct Lists<'a, 'o> {
    object: &'a Object<'o>,
    read: AlreadyRead,
    committed: ChargedList<Committed>,
    waiting: ChargedList<Fragment>,
    referred_to: ChargedList<Chunk>,
    of_objects: ChargedList<OfAnObject>,
}

pub fn read_its_contents(
    object: &Object<'_>,
    memory: &BoundedMemory,
    contents: &mut Contents,
) -> Read<()> {
    let mut lists = Lists {
        object,
        read: AlreadyRead::nothing_of(object, memory)?,
        committed: ChargedList::within(memory),
        waiting: ChargedList::within(memory),
        referred_to: ChargedList::within(memory),
        of_objects: ChargedList::within(memory),
    };
    contents.damaged |= was_damaged(lists.read_the_log())?;
    let mut root = Cursor::between(object, ROOT_LIST_AT, u64::MAX);
    match whole_chunk(&mut root) {
        Ok(chunk) => room_was_found(lists.waiting.pushed(Fragment {
            chunk,
            nodes_before: 0,
        }))?,
        read => contents.damaged |= was_damaged(read.map(|_| ()))?,
    }
    while let Some(fragment) = lists.waiting.pop() {
        contents.damaged |= was_damaged(lists.read_a_fragment(&fragment, contents))?;
    }
    lists.hand_over_what_is_referred_to(contents)?;
    lists.hand_over_what_objects_hold(memory, contents)?;
    search_for_what_no_list_names(object, contents)?;
    read_past_its_expected_end(object, contents)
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
    fn read_the_log(&mut self) -> Read<()> {
        let object = self.object;
        let mut transactions_left = Cursor::between(object, TRANSACTIONS_AT, u64::MAX).u32()?;
        let mut chunk = whole_chunk(&mut Cursor::between(object, LOG_AT, u64::MAX))?;
        while transactions_left > 0 {
            as_the_format_has_it(!chunk.is_nowhere() && !self.read.already(chunk.start))?;
            let end = chunk.start.saturating_add(chunk.length);
            as_the_format_has_it(end <= object.length())?;
            let mut log = Cursor::between(object, chunk.start, end);
            while transactions_left > 0 && log.left() >= NEXT_REFERENCE_LENGTH.saturating_add(8) {
                let list = log.u32()?;
                let nodes = log.u32()?;
                if list == END_OF_A_TRANSACTION {
                    transactions_left = transactions_left.saturating_sub(1);
                } else {
                    room_was_found(self.committed.pushed(Committed { list, nodes }))?;
                }
            }
            log.go_to(end.saturating_sub(NEXT_REFERENCE_LENGTH));
            chunk = whole_chunk(&mut log)?;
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
        Ok(())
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

    fn read_a_fragment(&mut self, fragment: &Fragment, contents: &mut Contents) -> Read<()> {
        let Chunk { start, length } = fragment.chunk;
        let end = start.saturating_add(length);
        as_the_format_has_it(
            length >= LIST_HEADER_LENGTH.saturating_add(LIST_END_LENGTH)
                && end <= self.object.length(),
        )?;
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_FRAGMENT)?;
        if self.read.already(start) {
            return Ok(());
        }
        let mut start_of_the_list = Cursor::between(self.object, start, end);
        let magic = start_of_the_list.u64()?;
        as_the_format_has_it(magic == LIST_MAGIC)?;
        let list = start_of_the_list.u32()?;
        start_of_the_list.u32()?;
        let end_of_the_nodes = end.saturating_sub(LIST_END_LENGTH);
        let mut after_the_nodes = Cursor::between(self.object, end_of_the_nodes, end);
        let next = whole_chunk(&mut after_the_nodes)?;
        let footer = after_the_nodes.u64()?;
        let in_use = self.committed_nodes(list)?;
        let mut read = fragment.nodes_before;
        let mut nodes = Cursor::between(self.object, start_of_the_list.at(), end_of_the_nodes);
        let mut whole = footer == LIST_FOOTER;
        let mut read_up_to = nodes.at();
        while read < in_use && nodes.left() >= 4 {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_NODE)?;
            let at = nodes.at();
            let header = nodes.u32()?;
            let id = header & 0x3ff;
            if id == 0 || id == END_OF_A_FRAGMENT {
                break;
            }
            let size = u64::from(header >> 10 & 0x1fff);
            if size < 4 || size.saturating_sub(4) > nodes.left() {
                whole = false;
                break;
            }
            self.read_a_node(id, header, &mut nodes, contents)?;
            let body = ObjectWindow {
                offset: nodes.at(),
                length: at.saturating_add(size).saturating_sub(nodes.at()),
            };
            contents.hold_a_value(self.object, body)?;
            nodes.go_to(at.saturating_add(size));
            read_up_to = nodes.at();
            read = read.saturating_add(1);
        }
        contents.hold_what_is_not_padding(
            self.object,
            ObjectWindow {
                offset: read_up_to,
                length: end_of_the_nodes.saturating_sub(read_up_to),
            },
        )?;
        if read < in_use && next.is_nowhere() && in_use != u32::MAX {
            whole = false;
        }
        if read < in_use && !next.is_nowhere() {
            room_was_found(self.waiting.pushed(Fragment {
                chunk: next,
                nodes_before: read,
            }))?;
        }
        as_the_format_has_it(whole)
    }

    fn read_a_node(
        &mut self,
        id: u32,
        header: u32,
        node: &mut Cursor<'_, '_>,
        contents: &mut Contents,
    ) -> Read<()> {
        contents.encrypted |= id == ENCRYPTION_KEY;
        match header >> 27 & 0xf {
            REFERS_TO_A_LIST => {
                let chunk = chunk_of_a_node(node, header)?;
                if !chunk.is_nowhere() {
                    room_was_found(self.waiting.pushed(Fragment {
                        chunk,
                        nodes_before: 0,
                    }))?;
                }
            }
            REFERS_TO_DATA if id != ENCRYPTION_KEY => {
                let chunk = chunk_of_a_node(node, header)?;
                if chunk.is_nowhere() {
                    return Ok(());
                }
                room_was_found(if id == FILE_DATA {
                    self.referred_to.pushed(chunk)
                } else {
                    self.of_objects.pushed(OfAnObject {
                        chunk,
                        holds_properties: if id == COUNTS_OF_REFERENCES {
                            HoldsProperties::No
                        } else {
                            HoldsProperties::Yes
                        },
                    })
                })?;
            }
            _ => {}
        }
        Ok(())
    }

    fn hand_over_what_objects_hold(
        &mut self,
        memory: &BoundedMemory,
        contents: &mut Contents,
    ) -> Read<()> {
        let object = self.object;
        charge_an_ordering(&object.work(), self.of_objects.len())?;
        self.of_objects
            .sort_by_key(|held| (held.chunk.start, std::cmp::Reverse(held.chunk.length)));
        self.of_objects
            .join_neighbours(|before, next| before.chunk.start == next.chunk.start);
        let mut sets = PropertySets::within(memory);
        let mut read_up_to = 0;
        for held in self.of_objects.as_slice() {
            let chunk = held.chunk;
            let end = chunk.start.saturating_add(chunk.length);
            if chunk.start < read_up_to || end > object.length() {
                contents.damaged = true;
            }
            let start = chunk.start.max(read_up_to);
            let window = ObjectWindow {
                offset: start,
                length: end.min(object.length()).saturating_sub(start),
            };
            match held.holds_properties {
                HoldsProperties::Yes => {
                    contents.hold_what_properties_hold(object, window, &mut sets)?;
                }
                HoldsProperties::No => contents.hold_what_is_not_padding(object, window)?,
            }
            read_up_to = read_up_to.max(window.end());
        }
        Ok(())
    }

    fn hand_over_what_is_referred_to(&mut self, contents: &mut Contents) -> Read<()> {
        let object = self.object;
        charge_an_ordering(&object.work(), self.referred_to.len())?;
        self.referred_to
            .sort_by_key(|chunk| (chunk.start, std::cmp::Reverse(chunk.length)));
        self.referred_to
            .join_neighbours(|before, next| before.start == next.start);
        let referred_to = self.referred_to.as_slice();
        let next = referred_to.iter().skip(1).map(|chunk| chunk.start);
        for (chunk, next) in referred_to.iter().zip(next.chain([u64::MAX])) {
            let end = chunk
                .start
                .saturating_add(chunk.length)
                .min(object.length())
                .min(next);
            if let Some(found) = file_data_at(object, chunk.start)? {
                if let Some(window) = found.whole_in(object)? {
                    contents.hold(window)?;
                    continue;
                }
                contents.damaged = true;
                let declared_end = found.data_at.saturating_add(found.declared);
                contents.hold(ObjectWindow {
                    offset: found.data_at,
                    length: declared_end
                        .min(end.max(found.data_at))
                        .saturating_sub(found.data_at),
                })?;
            } else {
                contents.damaged = true;
                contents.hold(ObjectWindow {
                    offset: chunk.start,
                    length: end.saturating_sub(chunk.start),
                })?;
            }
        }
        Ok(())
    }
}

fn search_for_what_no_list_names(object: &Object<'_>, contents: &mut Contents) -> Read<()> {
    let mut marks = Marks::none_read();
    let mut next = marks.next(object, 0)?;
    while let Some(mark) = next {
        let Some(found) = file_data_at(object, mark)? else {
            break;
        };
        if let Some(window) = found.whole_in(object)? {
            contents.hold(window)?;
            next = marks.next(object, window.end())?;
            continue;
        }
        contents.damaged = true;
        next = marks.next(object, found.data_at)?;
        let end = found
            .data_at
            .saturating_add(found.declared)
            .min(next.unwrap_or(object.length()));
        contents.hold(ObjectWindow {
            offset: found.data_at,
            length: end.saturating_sub(found.data_at),
        })?;
    }
    Ok(())
}

fn read_past_its_expected_end(object: &Object<'_>, contents: &mut Contents) -> Read<()> {
    let mut expected = Cursor::between(object, EXPECTED_LENGTH_AT, u64::MAX);
    if expected.left() < 8 {
        contents.damaged = true;
        return Ok(());
    }
    let expected = expected.u64()?.max(HEADER_LENGTH);
    contents.damaged |= expected > object.length();
    let start = expected.min(object.length());
    contents.hold_what_is_not_padding(
        object,
        ObjectWindow {
            offset: start,
            length: object.length().saturating_sub(start),
        },
    )
}
