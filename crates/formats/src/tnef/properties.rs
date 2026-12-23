use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tnef::contents::Content;

const UNITS_FOR_A_FIELD: u64 = 10;
const PADDED_TO: u64 = 4;
const MANY_VALUES: u16 = 0x1000;
const FIRST_NAMED_NUMBER: u16 = 0x8000;
const PROPERTY_SET_BYTES: u64 = 16;
const NAMED_BY_A_NUMBER: u32 = 0;
const NAMED_BY_A_TEXT: u32 = 1;
const COMPRESSED_RICH_TEXT: u16 = 0x1009;

const NUMBER_BYTES: u64 = 4;

const SHORT: u16 = 0x0002;
const LONG: u16 = 0x0003;
const FLOAT: u16 = 0x0004;
const DOUBLE: u16 = 0x0005;
const CURRENCY: u16 = 0x0006;
const FLOATING_DATE: u16 = 0x0007;
const ERROR: u16 = 0x000a;
const BOOLEAN: u16 = 0x000b;
const LONG_LONG: u16 = 0x0014;
const DATE: u16 = 0x0040;
const CLASS_IDENTIFIER: u16 = 0x0048;
const BINARY: u16 = 0x0102;
const OBJECT: u16 = 0x000d;
const TEXT: u16 = 0x001e;
const WIDE_TEXT: u16 = 0x001f;

const INTERFACE_BYTES: usize = 16;
const INTERFACE_LENGTH: u64 = 16;
const INTERFACES_BEFORE_AN_OBJECT: [[u8; INTERFACE_BYTES]; 3] = [
    interface_identifier([0x07, 0x03, 0x02, 0x00]),
    interface_identifier([0x0b, 0x00, 0x00, 0x00]),
    interface_identifier([0x0c, 0x00, 0x00, 0x00]),
];

const fn interface_identifier(first: [u8; 4]) -> [u8; INTERFACE_BYTES] {
    let [a, b, c, d] = first;
    [a, b, c, d, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyLists {
    One,
    OneForEachRow,
}

pub struct Properties {
    at: u64,
    end: u64,
    next: Next,
    lists_left: u32,
    left_in_the_list: u32,
    behind_an_unknown_interface: Option<ObjectWindow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Rows,
    List,
    Property,
    Name(Property),
    Values(Property),
    ValuesOfAnyLength { of: Property, left: u32 },
    Nothing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Property {
    kind: u16,
    number: u16,
}

enum Step {
    Read,
    Found(Content),
    NotAsTheFormatDefines,
}

impl Properties {
    pub const fn of(value: ObjectWindow, lists: PropertyLists) -> Self {
        Self {
            at: value.offset,
            end: value.end(),
            next: match lists {
                PropertyLists::One => Next::List,
                PropertyLists::OneForEachRow => Next::Rows,
            },
            lists_left: 0,
            left_in_the_list: 0,
            behind_an_unknown_interface: None,
        }
    }

    pub fn next(&mut self, file: &Object<'_>) -> Result<Option<Content>, InputError> {
        if let Some(object) = self.behind_an_unknown_interface.take() {
            return Ok(Some(Content::Value(object)));
        }
        while self.next != Next::Nothing {
            let unread = self.rest();
            match self.step(file)? {
                Step::Read => {}
                Step::Found(content) => return Ok(Some(content)),
                Step::NotAsTheFormatDefines => {
                    self.next = Next::Nothing;
                    self.at = self.end;
                    return Ok(Some(Content::NotAsTheFormatDefines(unread)));
                }
            }
        }
        Ok((self.at < self.end).then(|| {
            let after_the_last_list = self.rest();
            self.at = self.end;
            Content::NotAsTheFormatDefines(after_the_last_list)
        }))
    }

    fn step(&mut self, file: &Object<'_>) -> Result<Step, InputError> {
        match self.next {
            Next::Rows => {
                let Some(rows) = self.number(file)? else {
                    return Ok(Step::NotAsTheFormatDefines);
                };
                self.lists_left = rows;
                self.next = self.next_list();
            }
            Next::List => {
                let Some(properties) = self.number(file)? else {
                    return Ok(Step::NotAsTheFormatDefines);
                };
                self.left_in_the_list = properties;
                self.next = self.next_property();
            }
            Next::Property => {
                let Some([k0, k1, n0, n1]) = self.field(file)? else {
                    return Ok(Step::NotAsTheFormatDefines);
                };
                let property = Property {
                    kind: u16::from_le_bytes([k0, k1]),
                    number: u16::from_le_bytes([n0, n1]),
                };
                self.next = if property.number >= FIRST_NAMED_NUMBER {
                    Next::Name(property)
                } else {
                    Next::Values(property)
                };
            }
            Next::Name(property) => {
                self.next = Next::Values(property);
                return self.name(file);
            }
            Next::Values(property) => return self.values(property, file),
            Next::ValuesOfAnyLength { of, left } => {
                let Some(left) = left.checked_sub(1) else {
                    self.next = self.next_property();
                    return Ok(Step::Read);
                };
                self.next = Next::ValuesOfAnyLength { of, left };
                return self.value_of_any_length(of, file);
            }
            Next::Nothing => {}
        }
        Ok(Step::Read)
    }

    const fn next_list(&mut self) -> Next {
        match self.lists_left.checked_sub(1) {
            Some(left) => {
                self.lists_left = left;
                Next::List
            }
            None => Next::Nothing,
        }
    }

    const fn next_property(&mut self) -> Next {
        match self.left_in_the_list.checked_sub(1) {
            Some(left) => {
                self.left_in_the_list = left;
                Next::Property
            }
            None => self.next_list(),
        }
    }

    fn name(&mut self, file: &Object<'_>) -> Result<Step, InputError> {
        if self.passed_over(PROPERTY_SET_BYTES).is_none() {
            return Ok(Step::NotAsTheFormatDefines);
        }
        match self.number(file)? {
            Some(NAMED_BY_A_NUMBER) => Ok(match self.passed_over(NUMBER_BYTES) {
                Some(_) => Step::Read,
                None => Step::NotAsTheFormatDefines,
            }),
            Some(NAMED_BY_A_TEXT) => {
                let Some(length) = self.number(file)? else {
                    return Ok(Step::NotAsTheFormatDefines);
                };
                Ok(match self.passed_over(u64::from(length)) {
                    Some(name) => Step::Found(Content::Value(name)),
                    None => self.cut_short(),
                })
            }
            Some(_) | None => Ok(Step::NotAsTheFormatDefines),
        }
    }

    fn values(&mut self, property: Property, file: &Object<'_>) -> Result<Step, InputError> {
        let holds_many = property.kind & MANY_VALUES != 0;
        let fixed = match property.kind & !MANY_VALUES {
            BINARY | OBJECT | TEXT | WIDE_TEXT => {
                let Some(count) = self.number(file)? else {
                    return Ok(Step::NotAsTheFormatDefines);
                };
                if count != 1 && !holds_many {
                    return Ok(Step::NotAsTheFormatDefines);
                }
                self.next = Next::ValuesOfAnyLength {
                    of: property,
                    left: count,
                };
                return Ok(Step::Read);
            }
            SHORT | BOOLEAN => 2,
            LONG | FLOAT | ERROR => 4,
            DOUBLE | CURRENCY | FLOATING_DATE | LONG_LONG | DATE => 8,
            CLASS_IDENTIFIER => 16,
            _ => return Ok(Step::NotAsTheFormatDefines),
        };
        self.next = self.next_property();
        if !holds_many {
            return Ok(match self.passed_over(fixed) {
                Some(_) => Step::Read,
                None => Step::NotAsTheFormatDefines,
            });
        }
        let Some(count) = self.number(file)? else {
            return Ok(Step::NotAsTheFormatDefines);
        };
        let each = fixed.next_multiple_of(PADDED_TO);
        Ok(
            match self.passed_over(u64::from(count).saturating_mul(each)) {
                Some(numbers) => Step::Found(Content::Value(numbers)),
                None => Step::NotAsTheFormatDefines,
            },
        )
    }

    fn value_of_any_length(
        &mut self,
        property: Property,
        file: &Object<'_>,
    ) -> Result<Step, InputError> {
        let Some(length) = self.number(file)? else {
            return Ok(Step::NotAsTheFormatDefines);
        };
        let base = property.kind & !MANY_VALUES;
        let is_after_an_interface =
            base == OBJECT && self.starts_with_an_interface(length, file)?;
        if is_after_an_interface {
            self.at = self.at.saturating_add(INTERFACE_LENGTH);
        }
        let left = if is_after_an_interface {
            u64::from(length).saturating_sub(INTERFACE_LENGTH)
        } else {
            u64::from(length)
        };
        let Some(value) = self.passed_over(left) else {
            return Ok(self.cut_short());
        };
        if property.number == COMPRESSED_RICH_TEXT {
            return Ok(Step::Found(Content::RichText(value)));
        }
        if base == OBJECT && !is_after_an_interface {
            self.behind_an_unknown_interface =
                (value.length > INTERFACE_LENGTH).then(|| ObjectWindow {
                    offset: value.offset.saturating_add(INTERFACE_LENGTH),
                    length: value.length.saturating_sub(INTERFACE_LENGTH),
                });
            return Ok(Step::Found(Content::NotAsTheFormatDefines(value)));
        }
        Ok(Step::Found(Content::Value(value)))
    }

    fn starts_with_an_interface(&self, length: u32, file: &Object<'_>) -> Result<bool, InputError> {
        let mut start = [0; INTERFACE_BYTES];
        if start.length() > u64::from(length).min(self.rest().length) {
            return Ok(false);
        }
        file.work().charge_within_the_budget(UNITS_FOR_A_FIELD)?;
        file.read_at(self.at, &mut start)?;
        Ok(INTERFACES_BEFORE_AN_OBJECT.contains(&start))
    }

    const fn cut_short(&mut self) -> Step {
        let present = self.rest();
        self.at = self.end;
        self.next = Next::Nothing;
        Step::Found(Content::NotAsTheFormatDefines(present))
    }

    const fn rest(&self) -> ObjectWindow {
        ObjectWindow {
            offset: self.at,
            length: self.end.saturating_sub(self.at),
        }
    }

    fn passed_over(&mut self, length: u64) -> Option<ObjectWindow> {
        let rest = self.rest();
        if length > rest.length {
            return None;
        }
        let padded = length.next_multiple_of(PADDED_TO).min(rest.length);
        self.at = self.at.saturating_add(padded);
        Some(ObjectWindow {
            offset: rest.offset,
            length,
        })
    }

    fn number(&mut self, file: &Object<'_>) -> Result<Option<u32>, InputError> {
        Ok(self.field(file)?.map(u32::from_le_bytes))
    }

    fn field(&mut self, file: &Object<'_>) -> Result<Option<[u8; 4]>, InputError> {
        file.work().charge_within_the_budget(UNITS_FOR_A_FIELD)?;
        let mut field = [0; 4];
        let Some(window) = self.passed_over(field.length()) else {
            return Ok(None);
        };
        file.read_at(window.offset, &mut field)?;
        Ok(Some(field))
    }
}
