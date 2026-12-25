use crate::module::ObjectWindow;
use crate::xar_archive::extent::{Encoding, Extent, Field, Fields};
use crate::xar_archive::numbers::Number;
use crate::xml::names::LocalName;
use crate::xml::strict::ShortValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    Start { empty: bool },
    End,
    Text,
    Other,
}

pub struct NodeRead<'n> {
    pub node: Node,
    pub name: Option<&'n LocalName>,
    pub its_prefix_is_declared: bool,
    pub window: ObjectWindow,
    pub style: Option<&'n ShortValue>,
    pub number: Number,
    pub a_subdocument_may_be_written_otherwise: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subdocument {
    pub window: ObjectWindow,
    pub may_be_written_otherwise: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubdocumentOpen {
    from: u64,
    may_be_written_otherwise: bool,
}

impl SubdocumentOpen {
    pub const fn at(start: &NodeRead<'_>) -> Self {
        Self {
            from: start.window.end(),
            may_be_written_otherwise: start.a_subdocument_may_be_written_otherwise,
        }
    }

    pub const fn ended_at(self, end: &NodeRead<'_>) -> Subdocument {
        Subdocument {
            window: ObjectWindow {
                offset: self.from,
                length: end.window.offset.saturating_sub(self.from),
            },
            may_be_written_otherwise: self.may_be_written_otherwise,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandedOn {
    Member(Extent),
    Subdocument(Subdocument),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    SeekingTheTable,
    InsideASubdocument { open: SubdocumentOpen, deeper: u64 },
    BetweenMembers,
    InsideData,
    InsideAttributes,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextNodeIs {
    LookedAt,
    PassedOver,
    TheNumberOf(Field),
}

#[derive(Debug, Clone, Copy)]
pub struct AsTheReferenceReads {
    step: Step,
    next: NextNodeIs,
    fields: Fields,
}

impl AsTheReferenceReads {
    pub const fn new() -> Self {
        Self {
            step: Step::SeekingTheTable,
            next: NextNodeIs::LookedAt,
            fields: Fields::NONE_YET,
        }
    }

    pub fn read(&mut self, read: &NodeRead<'_>) -> Option<HandedOn> {
        if self.step == Step::Ended {
            return None;
        }
        match std::mem::replace(&mut self.next, NextNodeIs::LookedAt) {
            NextNodeIs::LookedAt => {}
            NextNodeIs::PassedOver => return None,
            NextNodeIs::TheNumberOf(field) => {
                if read.node == Node::Text
                    && let Some(value) = read.number.as_the_reference_reads_it()
                {
                    self.fields.take(field, value);
                }
                return None;
            }
        }
        let is = |name: &[u8]| {
            read.its_prefix_is_declared && read.name.is_some_and(|read| read.is(name))
        };
        match (self.step, read.node) {
            (Step::SeekingTheTable, Node::Start { .. }) if is(b"toc") => {
                self.step = Step::BetweenMembers;
            }
            (Step::SeekingTheTable, Node::Start { empty }) if is(b"subdoc") => {
                if empty {
                    self.next = NextNodeIs::PassedOver;
                } else {
                    self.step = Step::InsideASubdocument {
                        open: SubdocumentOpen::at(read),
                        deeper: 0,
                    };
                }
            }
            (Step::InsideASubdocument { open, deeper }, Node::Start { empty: false }) => {
                self.step = Step::InsideASubdocument {
                    open,
                    deeper: deeper.saturating_add(1),
                };
            }
            (Step::InsideASubdocument { open, deeper }, Node::End) => {
                let Some(deeper) = deeper.checked_sub(1) else {
                    self.step = Step::SeekingTheTable;
                    self.next = NextNodeIs::PassedOver;
                    return Some(HandedOn::Subdocument(open.ended_at(read)));
                };
                self.step = Step::InsideASubdocument { open, deeper };
            }
            (Step::BetweenMembers, Node::Start { .. }) => {
                if is(b"data") {
                    self.step = Step::InsideData;
                } else if is(b"ea") {
                    self.step = Step::InsideAttributes;
                }
            }
            (Step::BetweenMembers, Node::End) if is(b"xar") => self.step = Step::Ended,
            (Step::InsideData, Node::End) if is(b"data") => return self.end_of_a_member(),
            (Step::InsideAttributes, Node::End) if is(b"ea") => return self.end_of_a_member(),
            (Step::InsideData | Step::InsideAttributes, Node::Start { .. }) => {
                self.read_a_field(read);
            }
            _ => {}
        }
        None
    }

    pub const fn reads_a_number(&self) -> bool {
        matches!(self.next, NextNodeIs::TheNumberOf(_))
    }

    pub fn what_it_reads_at_the_end(self) -> Option<HandedOn> {
        matches!(self.step, Step::InsideData | Step::InsideAttributes)
            .then(|| self.fields.as_the_reference_needs_them())
            .flatten()
            .map(HandedOn::Member)
    }

    fn read_a_field(&mut self, read: &NodeRead<'_>) {
        let Some(name) = read.name.filter(|_| read.its_prefix_is_declared) else {
            return;
        };
        if let Some(field) = Field::named(name) {
            self.next = NextNodeIs::TheNumberOf(field);
        } else if name.is(b"encoding") {
            self.fields.encoding = Encoding::as_the_reference_reads_it(read.style);
        } else if name.is(b"archived-checksum")
            || name.is(b"extracted-checksum")
            || name.is(b"unarchived-checksum")
        {
            self.next = NextNodeIs::PassedOver;
        }
    }

    fn end_of_a_member(&mut self) -> Option<HandedOn> {
        let read = std::mem::replace(&mut self.fields, Fields::NONE_YET);
        let member = read.as_the_reference_needs_them();
        self.step = if member.is_some() {
            Step::BetweenMembers
        } else {
            Step::Ended
        };
        member.map(HandedOn::Member)
    }
}
