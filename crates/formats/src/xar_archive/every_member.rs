use crate::memory_held::bytes_of;
use crate::xar_archive::as_the_reference_reads::{Node, NodeRead, Subdocument, SubdocumentOpen};
use crate::xar_archive::extent::{Encoding, Extent, Field, Fields};
use crate::xar_archive::numbers::Number;
use crate::xml::names::LocalName;

const MOST_MEMBERS_OPEN_AT_ONCE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Data,
    Attributes,
    OfTheArchiveItself,
}

impl Kind {
    fn named(name: &LocalName) -> Option<Self> {
        if name.is(b"data") {
            Some(Self::Data)
        } else if name.is(b"ea") {
            Some(Self::Attributes)
        } else if name.is(b"checksum") || name.is(b"signature") || name.is(b"x-signature") {
            Some(Self::OfTheArchiveItself)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Open {
    kind: Kind,
    fields: Fields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Described {
    Member(Extent),
    OfTheArchiveItself(Extent),
    Subdocument(Subdocument),
}

pub struct EveryMember {
    open: Vec<Open>,
    number: Option<(Field, Number)>,
    subdocument_open: Option<SubdocumentOpen>,
    pub some_were_not_understood: bool,
}

impl EveryMember {
    pub const fn new() -> Self {
        Self {
            open: Vec::new(),
            number: None,
            subdocument_open: None,
            some_were_not_understood: false,
        }
    }

    pub const fn bytes_held(&self) -> usize {
        bytes_of::<Open>(self.open.capacity())
    }

    pub fn read(&mut self, read: &NodeRead<'_>) -> Option<Described> {
        match (read.node, read.name) {
            (Node::Text, _) => {
                if let Some((_, number)) = &mut self.number {
                    if number.has_begun() {
                        self.some_were_not_understood = true;
                    } else {
                        *number = read.number;
                    }
                }
                None
            }
            (Node::Start { empty }, Some(name)) => {
                self.end_the_number();
                self.element_started(name, empty, read);
                None
            }
            (Node::End, Some(name)) => {
                self.end_the_number();
                self.element_ended(name, read)
            }
            _ => None,
        }
    }

    pub const fn reads_a_number(&self) -> bool {
        self.number.is_some()
    }

    pub fn end(&mut self) -> Option<Described> {
        self.end_the_number();
        while let Some(open) = self.open.pop() {
            if let Some(described) = self.described(open) {
                return Some(described);
            }
        }
        None
    }

    fn element_started(&mut self, name: &LocalName, empty: bool, read: &NodeRead<'_>) {
        if let Some(open) = self.open.last_mut() {
            if let Some(field) = Field::named(name) {
                self.number = Some((field, Number::NONE_YET));
                if empty {
                    self.end_the_number();
                }
                return;
            }
            if name.is(b"encoding") {
                open.fields.encoding = Encoding::of_any_case(read.style);
                return;
            }
        }
        if empty {
            return;
        }
        if name.is(b"subdoc") {
            self.subdocument_open
                .get_or_insert(SubdocumentOpen::at(read));
        }
        let Some(kind) = Kind::named(name) else {
            return;
        };
        if self.open.len() >= MOST_MEMBERS_OPEN_AT_ONCE {
            self.some_were_not_understood = true;
            self.open.clear();
        }
        self.open.push(Open {
            kind,
            fields: Fields::NONE_YET,
        });
    }

    fn element_ended(&mut self, name: &LocalName, read: &NodeRead<'_>) -> Option<Described> {
        if name.is(b"subdoc") {
            return self
                .subdocument_open
                .take()
                .map(|open| Described::Subdocument(open.ended_at(read)));
        }
        let kind = Kind::named(name)?;
        let open = self.open.pop_if(|open| open.kind == kind)?;
        self.described(open)
    }

    fn described(&mut self, open: Open) -> Option<Described> {
        let described = match open.kind {
            Kind::Data | Kind::Attributes => open.fields.of_a_member().map(Described::Member),
            Kind::OfTheArchiveItself => open
                .fields
                .of_the_archive_itself()
                .map(Described::OfTheArchiveItself),
        };
        self.some_were_not_understood |= described.is_none() && !open.fields.are_none();
        described
    }

    fn end_the_number(&mut self) {
        let Some((field, number)) = self.number.take() else {
            return;
        };
        match (number.alone(), self.open.last_mut()) {
            (Some(value), Some(open)) => open.fields.take(field, value),
            _ => self.some_were_not_understood = true,
        }
    }
}
