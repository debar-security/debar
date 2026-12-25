use debar_platform::input::InputError;

use crate::xml::characters::{Broken, Encoding};
use crate::xml::declaration::{DECLARATION_READ, Declared, DeclaredCharacters, declaration_in};
use crate::xml::names::pass_a_name;
use crate::xml::strict::{DocumentType, Entities, Event, Place, StrictReader, UNITS_FOR_A_STOP};

const DOCUMENT_TYPE_OPENS: &[u8] = b"<!DOCTYPE";
const UNITS_FOR_A_PART_OF_THE_SUBSET: u64 = 8;

impl StrictReader<'_> {
    pub(super) fn pass_the_declaration(&mut self) -> Result<bool, InputError> {
        let work = self.bytes.work();
        let declared = declaration_in(self.bytes.at_least(DECLARATION_READ)?, &work)?;
        let Declared::Understood(declaration) = declared else {
            return Ok(false);
        };
        let (encoding, known_to_the_reference) = match declaration.characters {
            DeclaredCharacters::ReadInPlace {
                encoding,
                known_to_the_reference,
            } => (encoding, known_to_the_reference),
            DeclaredCharacters::ToTranscode { .. } | DeclaredCharacters::Utf16 => {
                (Encoding::HoldsAscii, false)
            }
            DeclaredCharacters::Unknown => return Ok(false),
        };
        let Some(ends_at) = declaration.ends_at else {
            return Ok(false);
        };
        self.encoding = encoding;
        self.is_read_by_the_reference = known_to_the_reference
            && declaration.begins_as_it_should
            && declaration.ends_as_it_should;
        self.bytes.pass(ends_at);
        Ok(true)
    }

    pub(super) fn document_type(&mut self) -> Result<Event, Broken> {
        let first_of_its_kind = self.place
            == Place::Before {
                a_document_type_was_read: false,
            };
        if !first_of_its_kind || !self.bytes.pass_if_next(DOCUMENT_TYPE_OPENS)? {
            return Err(Broken::Malformed);
        }
        self.document_type = DocumentType::DeclaresNothing;
        self.pass_spaces()?;
        pass_a_name(&mut self.bytes, self.encoding)?;
        loop {
            match self.pass_up_to_one_of(b"\"'[<>")? {
                quote @ (b'"' | b'\'') => self.pass_a_literal(quote)?,
                b'[' => {
                    self.bytes.pass(1);
                    self.internal_subset()?;
                    self.pass_spaces()?;
                    if self.bytes.pass_if_next(b">")? {
                        break;
                    }
                    return Err(Broken::Malformed);
                }
                b'>' => {
                    self.bytes.pass(1);
                    break;
                }
                _ => return Err(Broken::Malformed),
            }
        }
        if self.entities == Entities::NoneDeclared {
            self.entities = Entities::MayBeDeclared;
        }
        self.place = Place::Before {
            a_document_type_was_read: true,
        };
        Ok(Event::TextBesideMarkup)
    }

    fn internal_subset(&mut self) -> Result<(), Broken> {
        loop {
            self.bytes.charge(UNITS_FOR_A_PART_OF_THE_SUBSET)?;
            self.pass_spaces()?;
            if self.bytes.pass_if_next(b"]")? {
                return Ok(());
            }
            if self.bytes.pass_if_next(b"<!--")? {
                self.pass_until(b"-->")?;
            } else if self.bytes.pass_if_next(b"<?")? {
                self.instruction_in_the_subset()?;
            } else if self.bytes.pass_if_next(b"<!")? {
                self.markup_declaration()?;
            } else if self.bytes.pass_if_next(b"%")? {
                pass_a_name(&mut self.bytes, self.encoding)?;
                if !self.bytes.pass_if_next(b";")? {
                    return Err(Broken::Malformed);
                }
                self.is_read_by_the_reference = false;
            } else {
                return Err(Broken::Malformed);
            }
        }
    }

    fn instruction_in_the_subset(&mut self) -> Result<(), Broken> {
        let mut the_reference_seeks = None;
        loop {
            let stop = self.pass_up_to_one_of(b"?\"'<")?;
            if self.bytes.pass_if_next(b"?>")? {
                break;
            }
            let opens_a_comment = stop == b'<' && self.bytes.pass_if_next(b"<!--")?;
            if !opens_a_comment {
                self.bytes.pass(1);
            }
            the_reference_seeks = match (the_reference_seeks, stop) {
                (None, b'"' | b'\'') => Some(stop),
                (None, _) if opens_a_comment => Some(stop),
                (Some(sought), _) if sought == stop && !opens_a_comment => None,
                (seeks, _) => seeks,
            };
        }
        if the_reference_seeks.is_some() {
            self.is_read_by_the_reference = false;
        }
        Ok(())
    }

    fn markup_declaration(&mut self) -> Result<(), Broken> {
        self.document_type = DocumentType::DeclaresSomething;
        pass_a_name(&mut self.bytes, self.encoding)?;
        loop {
            match self.pass_up_to_one_of(b"\"'<>")? {
                quote @ (b'"' | b'\'') => self.pass_a_literal(quote)?,
                b'>' => {
                    self.bytes.pass(1);
                    return Ok(());
                }
                _ => return Err(Broken::Malformed),
            }
        }
    }

    fn pass_a_literal(&mut self, quote: u8) -> Result<(), Broken> {
        self.bytes.pass(1);
        loop {
            if self.pass_up_to_one_of(&[quote, b'<'])? == quote {
                self.bytes.pass(1);
                return Ok(());
            }
            self.entities = Entities::MayHoldElements;
            self.bytes.pass(1);
        }
    }

    fn pass_up_to_one_of(&mut self, sought: &[u8]) -> Result<u8, Broken> {
        self.bytes.charge(UNITS_FOR_A_STOP)?;
        loop {
            let rest = self.bytes.rest()?;
            if rest.is_empty() {
                return Err(Broken::Malformed);
            }
            let found = rest
                .iter()
                .position(|byte| sought.contains(byte))
                .and_then(|at| Some((at, *rest.get(at)?)));
            let held = rest.len();
            self.bytes.pass(found.map_or(held, |(at, _)| at));
            if let Some((_, byte)) = found {
                return Ok(byte);
            }
        }
    }

    fn pass_until(&mut self, ends: &[u8]) -> Result<(), Broken> {
        let first = ends.get(..1).unwrap_or_default();
        loop {
            self.pass_up_to_one_of(first)?;
            if self.bytes.pass_if_next(ends)? {
                return Ok(());
            }
            self.bytes.pass(1);
        }
    }
}
