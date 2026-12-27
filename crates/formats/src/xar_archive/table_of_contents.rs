use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::BoundedMemory;
use crate::memory_held::{MemoryHeld, bytes_of};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::xar_archive::as_the_reference_reads::{
    AsTheReferenceReads, HandedOn, Node, NodeRead, Subdocument,
};
use crate::xar_archive::every_member::{Described, EveryMember};
use crate::xar_archive::extent::{Extent, Field};
use crate::xar_archive::numbers::Number;
use crate::xml::names::Name;
use crate::xml::pushes::{SeenIn, open_text_seen_in, push_of};
use crate::xml::strict::{
    Attribute, Construct, Event, Fault, NumbersOfReferences, ShortValue, StrictReader,
};
use crate::xml::text::{Markup, TextOfAnElement};
use crate::xml::tolerant::TolerantReader;
use crate::xml::transcoded::Transcoded;

const UNITS_FOR_A_NODE: u64 = 4;
const BYTES_OF_A_NUMBER_READ_FOR_A_UNIT: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBy {
    TheReference,
    DebarAlone,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    Member {
        extent: Extent,
        read_by: ReadBy,
    },
    OfTheArchiveItself(Extent),
    Subdocument {
        subdocument: Subdocument,
        read_by: ReadBy,
    },
}

impl Found {
    const fn read_by_debar_alone(self) -> Self {
        match self {
            Self::Member { extent, .. } => Self::Member {
                extent,
                read_by: ReadBy::DebarAlone,
            },
            Self::Subdocument { subdocument, .. } => Self::Subdocument {
                subdocument,
                read_by: ReadBy::DebarAlone,
            },
            Self::OfTheArchiveItself(_) => self,
        }
    }
}

struct Waiting {
    found: Found,
    seen_in: u64,
}

#[derive(Clone, Copy)]
struct BeforeANumber {
    reference: AsTheReferenceReads,
    number_seen_in: u64,
}

impl BeforeANumber {
    fn unless_an_open_text_follows(self, text: ObjectWindow, push: u64) -> Option<Self> {
        let seen_in = open_text_seen_in(text.offset, text.end());
        let follows = seen_in.is_some_and(|seen| seen == self.number_seen_in && seen < push);
        (!follows).then_some(self)
    }
}

enum Reader<'o> {
    Strict(StrictReader<'o>),
    Tolerant(TolerantReader<'o>),
    Ended,
}

pub struct TableOfContents<'o> {
    object: Object<'o>,
    reader: Reader<'o>,
    position: u64,
    reference: Option<AsTheReferenceReads>,
    reference_before_this_push: AsTheReferenceReads,
    before_a_number_nothing_follows: Option<BeforeANumber>,
    this_push: u64,
    every_member: EveryMember,
    waiting: VecDeque<Waiting>,
    released: VecDeque<Found>,
    broken: bool,
    held: MemoryHeld,
    was_cut_short_for_want_of_room: bool,
}

impl<'o> TableOfContents<'o> {
    pub fn new(
        object: Object<'o>,
        transcoded: Option<Transcoded>,
        is_read_by_the_reference: bool,
        memory: &BoundedMemory,
    ) -> Self {
        let numbers = NumbersOfReferences::EndInASemicolon;
        Self {
            reader: Reader::Strict(match transcoded {
                Some(transcoded) => {
                    StrictReader::after_the_declaration(object.clone(), transcoded, numbers)
                }
                None => StrictReader::new(object.clone(), numbers),
            }),
            object,
            position: 0,
            reference: is_read_by_the_reference.then(AsTheReferenceReads::new),
            reference_before_this_push: AsTheReferenceReads::new(),
            before_a_number_nothing_follows: None,
            this_push: 0,
            every_member: EveryMember::new(),
            waiting: VecDeque::new(),
            released: VecDeque::new(),
            broken: false,
            held: MemoryHeld::within(memory),
            was_cut_short_for_want_of_room: false,
        }
    }

    pub const fn is_damaged(&self) -> bool {
        self.broken || self.every_member.some_were_not_understood
    }

    pub const fn was_cut_short_for_want_of_room(&self) -> bool {
        self.was_cut_short_for_want_of_room
    }

    pub fn next_found(&mut self) -> Result<Option<Found>, InputError> {
        loop {
            if let Some(found) = self.released.pop_front() {
                return Ok(Some(found));
            }
            let mut style = None;
            let mut note = |attribute: &Attribute| {
                if attribute.name.prefix.is_none() && attribute.name.local.is(b"style") {
                    style = Some(attribute.short_value);
                }
            };
            let (event, position) = match &mut self.reader {
                Reader::Ended => return Ok(None),
                Reader::Strict(reader) => (reader.next_event(&mut note)?, reader.position()),
                Reader::Tolerant(reader) => (reader.next_event(&mut note)?, reader.position()),
            };
            self.note_what_the_reader_met();
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_NODE)?;
            let from = std::mem::replace(&mut self.position, position);
            match event {
                Event::Started { tag, empty } => {
                    self.a_node(Node::Start { empty }, Some(&tag.name), from, style)?;
                }
                Event::Ended(tag) => {
                    self.a_node(Node::End, Some(&tag.name), from, None)?;
                }
                Event::Text => self.a_node(Node::Text, None, from, None)?,
                Event::TextBesideMarkup => self.a_node(Node::Other, None, from, None)?,
                Event::Finished => self.the_end(),
                Event::Broken(fault) => self.go_on_tolerantly(fault),
            }
            if !self.held.is_now(self.bytes_held()) {
                self.was_cut_short_for_want_of_room = true;
                self.reader = Reader::Ended;
                self.release_what_was_seen_before(u64::MAX);
            }
        }
    }

    fn bytes_held(&self) -> usize {
        let reader = match &self.reader {
            Reader::Strict(reader) => reader.bytes_held(),
            Reader::Tolerant(reader) => reader.bytes_held(),
            Reader::Ended => 0,
        };
        reader
            .saturating_add(self.every_member.bytes_held())
            .saturating_add(bytes_of::<Waiting>(self.waiting.capacity()))
            .saturating_add(bytes_of::<Found>(self.released.capacity()))
    }

    fn a_node(
        &mut self,
        node: Node,
        name: Option<&Name>,
        from: u64,
        style: Option<ShortValue>,
    ) -> Result<(), InputError> {
        let window = ObjectWindow {
            offset: from,
            length: self.position.saturating_sub(from),
        };
        let number = if node == Node::Text && self.a_number_is_read() {
            self.number_in(window)?
        } else {
            Number::NONE_YET
        };
        let its_prefix_is_declared = match (&self.reader, name) {
            (Reader::Strict(reader), Some(name)) => reader.is_declared(name)?,
            _ => true,
        };
        let read = NodeRead {
            node,
            name: name.map(|name| &name.local),
            its_prefix_is_declared,
            window,
            style: style.as_ref(),
            number,
            a_subdocument_may_be_written_otherwise: match &self.reader {
                Reader::Strict(reader) => {
                    reader.a_namespace_is_declared() || reader.a_document_type_was_read()
                }
                Reader::Tolerant(_) | Reader::Ended => true,
            },
        };
        let seen_in = push_of(match node {
            Node::Text => self.position,
            Node::Start { .. } | Node::End | Node::Other => self.position.saturating_sub(1),
        });
        self.release_what_was_seen_before(seen_in);
        let by_the_reference = self.read_as_the_reference_does(&read, seen_in);
        let described = self.every_member.read(&read);
        for found in both_readings(by_the_reference, described) {
            if self.reference.is_some() {
                self.waiting.push_back(Waiting { found, seen_in });
            } else {
                self.released.push_back(found);
            }
        }
        Ok(())
    }

    fn read_as_the_reference_does(
        &mut self,
        read: &NodeRead<'_>,
        seen_in: u64,
    ) -> Option<HandedOn> {
        let reference = self.reference.as_mut()?;
        if seen_in > self.this_push {
            self.this_push = seen_in;
            self.reference_before_this_push = self
                .before_a_number_nothing_follows
                .and_then(|before| {
                    if read.node == Node::Text {
                        before.unless_an_open_text_follows(read.window, seen_in)
                    } else {
                        Some(before)
                    }
                })
                .map_or(*reference, |before| before.reference);
        }
        let follows = match read.node {
            Node::Start { .. } | Node::Other => true,
            Node::End => read.name.is_none_or(|name| Field::named(name).is_none()),
            Node::Text => {
                self.position < self.object.length()
                    || open_text_seen_in(read.window.offset, read.window.end()).is_some()
            }
        };
        if read.node == Node::Text && reference.reads_a_number() {
            self.before_a_number_nothing_follows = Some(BeforeANumber {
                reference: *reference,
                number_seen_in: seen_in,
            });
        } else if follows {
            self.before_a_number_nothing_follows = None;
        }
        reference.read(read)
    }

    const fn a_number_is_read(&self) -> bool {
        self.every_member.reads_a_number()
            || match &self.reference {
                Some(reference) => reference.reads_a_number(),
                None => false,
            }
    }

    fn number_in(&self, window: ObjectWindow) -> Result<Number, InputError> {
        let units = window.length.div_ceil(BYTES_OF_A_NUMBER_READ_FOR_A_UNIT);
        self.object.work().charge_within_the_budget(units)?;
        let mut number = Number::NONE_YET;
        TextOfAnElement::new(
            self.object.clone(),
            window,
            Markup::EndsTheText,
            NumbersOfReferences::EndInASemicolon,
        )
        .each_piece::<InputError>(&mut |piece| {
            number.read(piece);
            Ok(())
        })?;
        Ok(number)
    }

    fn release_what_was_seen_before(&mut self, push: u64) {
        while let Some(seen) = self.waiting.pop_front_if(|waiting| waiting.seen_in < push) {
            self.released.push_back(seen.found);
        }
    }

    fn the_end(&mut self) {
        self.reader = Reader::Ended;
        self.release_what_was_seen_before(u64::MAX);
        let left = self
            .reference
            .take()
            .and_then(AsTheReferenceReads::what_it_reads_at_the_end);
        self.released.extend(left.map(by_the_reference));
        while let Some(described) = self.every_member.end() {
            self.released.push_back(by_debar(described));
        }
    }

    fn note_what_the_reader_met(&mut self) {
        let Reader::Strict(reader) = &mut self.reader else {
            return;
        };
        let is_read_by_the_reference =
            reader.is_read_by_the_reference() && !reader.a_document_type_declares_something();
        if let Some(fault) = reader.outgrew_the_reference() {
            self.broken = true;
            self.the_reference_stops_at(fault);
        } else if !is_read_by_the_reference {
            self.reference = None;
        }
    }

    fn the_reference_stops_at(&mut self, fault: Fault) {
        let push = match fault.seen_in {
            SeenIn::Push(push) => push,
            SeenIn::TheEnd => u64::MAX,
        };
        self.release_what_was_seen_before(push);
        let text = ObjectWindow {
            offset: self.position,
            length: fault.at.saturating_sub(self.position),
        };
        let breaks_in_a_text = matches!(fault.construct, Construct::Text | Construct::Reference);
        let before_the_fault = self.reference.take().map(|reference| {
            if push > self.this_push {
                self.before_a_number_nothing_follows
                    .and_then(|before| {
                        if breaks_in_a_text {
                            before.unless_an_open_text_follows(text, push)
                        } else {
                            Some(before)
                        }
                    })
                    .map_or(reference, |before| before.reference)
            } else {
                self.reference_before_this_push
            }
        });
        self.released.extend(
            before_the_fault
                .and_then(AsTheReferenceReads::what_it_reads_at_the_end)
                .map(by_the_reference),
        );
        self.released.extend(
            self.waiting
                .drain(..)
                .map(|waiting| waiting.found.read_by_debar_alone()),
        );
    }

    fn go_on_tolerantly(&mut self, fault: Fault) {
        self.broken = true;
        self.the_reference_stops_at(fault);
        if let Reader::Strict(reader) = std::mem::replace(&mut self.reader, Reader::Ended) {
            self.position = fault.construct_at;
            self.reader = Reader::Tolerant(TolerantReader::going_on_from(
                fault.construct_at,
                reader.into_bytes(),
            ));
        }
    }
}

const fn by_the_reference(handed_on: HandedOn) -> Found {
    match handed_on {
        HandedOn::Member(extent) => Found::Member {
            extent,
            read_by: ReadBy::TheReference,
        },
        HandedOn::Subdocument(subdocument) => Found::Subdocument {
            subdocument,
            read_by: ReadBy::TheReference,
        },
    }
}

const fn by_debar(described: Described) -> Found {
    match described {
        Described::Member(extent) => Found::Member {
            extent,
            read_by: ReadBy::DebarAlone,
        },
        Described::OfTheArchiveItself(extent) => Found::OfTheArchiveItself(extent),
        Described::Subdocument(subdocument) => Found::Subdocument {
            subdocument,
            read_by: ReadBy::DebarAlone,
        },
    }
}

fn both_readings(
    handed_on: Option<HandedOn>,
    described: Option<Described>,
) -> impl Iterator<Item = Found> {
    let (first, second) = match (handed_on, described) {
        (Some(HandedOn::Member(read)), Some(Described::Member(described)))
            if read.is_the_same_as(described) =>
        {
            (
                Some(Found::Member {
                    extent: described,
                    read_by: ReadBy::Both,
                }),
                None,
            )
        }
        (Some(HandedOn::Subdocument(read)), Some(Described::Subdocument(described)))
            if read == described =>
        {
            (Some(by_the_reference(HandedOn::Subdocument(read))), None)
        }
        (read, described) => (read.map(by_the_reference), described.map(by_debar)),
    };
    first.into_iter().chain(second)
}

#[cfg(test)]
mod tests;
