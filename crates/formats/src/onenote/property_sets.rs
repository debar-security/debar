use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Cursor, Read, Unread, holds, room_was_found};

const PROPERTY_NUMBER: u32 = 0x3ff_ffff;
const UNITS_FOR_A_SET: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Nothing,
    Bool,
    U8,
    U16,
    U32,
    U64,
    Bytes,
    OneObject,
    Objects,
    OneSpace,
    Spaces,
    OneContext,
    Contexts,
    Sets,
    OneSet,
}

impl Form {
    const fn of(property: u32) -> Option<Self> {
        Some(match property >> 26 & 0x1f {
            0x1 => Self::Nothing,
            0x2 => Self::Bool,
            0x3 => Self::U8,
            0x4 => Self::U16,
            0x5 => Self::U32,
            0x6 => Self::U64,
            0x7 => Self::Bytes,
            0x8 => Self::OneObject,
            0x9 => Self::Objects,
            0xa => Self::OneSpace,
            0xb => Self::Spaces,
            0xc => Self::OneContext,
            0xd => Self::Contexts,
            0x10 => Self::Sets,
            0x11 => Self::OneSet,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Found {
    number: u32,
    place: u32,
    pub form: Form,
    pub value: u64,
    pub at: u64,
    objects: u64,
    spaces: u64,
}

impl Found {
    pub const fn is(&self, number: u32) -> bool {
        self.number == number
    }
}

struct Frame {
    numbers_at: u64,
    read: u32,
    count: u32,
    first_found: usize,
    sets_left: u32,
}

pub struct PropertySets {
    found: ChargedList<Found>,
    frames: ChargedList<Frame>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Referring {
    ToObjects,
    ToSpaces,
}

impl PropertySets {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            found: ChargedList::within(memory),
            frames: ChargedList::within(memory),
        }
    }

    pub fn find(&self, number: u32) -> Option<Found> {
        self.found
            .as_slice()
            .binary_search_by_key(&(number & PROPERTY_NUMBER), |found| found.number)
            .ok()
            .and_then(|at| self.found.as_slice().get(at))
            .copied()
    }

    pub fn references_before(
        &self,
        object: &Object<'_>,
        property: Found,
        referring: Referring,
    ) -> Read<u64> {
        object
            .work()
            .charge_within_the_budget(u64::try_from(self.found.len()).unwrap_or(u64::MAX))?;
        Ok(self
            .found
            .as_slice()
            .iter()
            .filter(|found| found.place < property.place)
            .map(|found| match referring {
                Referring::ToObjects => found.objects,
                Referring::ToSpaces => found.spaces,
            })
            .fold(0, u64::saturating_add))
    }

    pub fn read(&mut self, object: &Object<'_>, start: u64, end: u64) -> Read<u64> {
        self.read_with_each_value(object, start, end, &mut |_| Ok(()))
    }

    pub fn read_with_each_value(
        &mut self,
        object: &Object<'_>,
        start: u64,
        end: u64,
        each_value: &mut dyn FnMut(ObjectWindow) -> Read<()>,
    ) -> Read<u64> {
        self.found.clear();
        self.frames.clear();
        let mut numbers = Cursor::between(object, start, end);
        let mut values = Cursor::between(object, start, end);
        self.open(&mut values)?;
        loop {
            let Some(frame) = self.frames.last_mut() else {
                return Ok(values.at());
            };
            if frame.sets_left > 0 {
                frame.sets_left = frame.sets_left.saturating_sub(1);
                self.open(&mut values)?;
                continue;
            }
            if frame.read == frame.count {
                if self.close(object)? {
                    return Ok(values.at());
                }
                continue;
            }
            let place = frame.read;
            frame.read = place.saturating_add(1);
            numbers.go_to(
                frame
                    .numbers_at
                    .saturating_add(u64::from(place).saturating_mul(4)),
            );
            let property = numbers.u32()?;
            self.read_a_value(property, place, &mut values, each_value)?;
        }
    }

    fn open(&mut self, values: &mut Cursor<'_, '_>) -> Read<()> {
        let count = u32::from(values.u16()?);
        let numbers_at = values.at();
        values.skip(u64::from(count).saturating_mul(4))?;
        room_was_found(self.frames.pushed(Frame {
            numbers_at,
            read: 0,
            count,
            first_found: self.found.len(),
            sets_left: 0,
        }))
    }

    fn read_a_value(
        &mut self,
        property: u32,
        place: u32,
        values: &mut Cursor<'_, '_>,
        each_value: &mut dyn FnMut(ObjectWindow) -> Read<()>,
    ) -> Read<()> {
        let form = Form::of(property).ok_or(Unread::NotAsTheFormatHasIt)?;
        let value = match form {
            Form::Nothing | Form::OneSet => 0,
            Form::OneObject | Form::OneSpace | Form::OneContext => 1,
            Form::Bool => u64::from(property >> 31),
            Form::U8 => u64::from(values.u8()?),
            Form::U16 => u64::from(values.u16()?),
            Form::U32
            | Form::Bytes
            | Form::Objects
            | Form::Spaces
            | Form::Contexts
            | Form::Sets => u64::from(values.u32()?),
            Form::U64 => values.u64()?,
        };
        if form == Form::Sets {
            values.u32()?;
        }
        let at = values.at();
        if form == Form::Bytes {
            values.skip(value)?;
            each_value(ObjectWindow {
                offset: at,
                length: value,
            })?;
        }
        let referring = |one: Form, many: Form| {
            if form == one || form == many {
                value
            } else {
                0
            }
        };
        room_was_found(self.found.pushed(Found {
            number: property & PROPERTY_NUMBER,
            place,
            form,
            value,
            at,
            objects: referring(Form::OneObject, Form::Objects),
            spaces: referring(Form::OneSpace, Form::Spaces),
        }))?;
        if let (Form::Sets, Some(frame)) = (form, self.frames.last_mut()) {
            frame.sets_left = u32::try_from(value).unwrap_or(u32::MAX);
        }
        if form == Form::OneSet {
            self.open(values)?;
        }
        Ok(())
    }

    fn close(&mut self, object: &Object<'_>) -> Read<bool> {
        let Some(frame) = self.frames.pop() else {
            return Ok(true);
        };
        let first = frame.first_found;
        let count = self.found.len().saturating_sub(first);
        object.work().charge_within_the_budget(
            u64::try_from(count)
                .unwrap_or(u64::MAX)
                .saturating_mul(u64::from(count.checked_ilog2().unwrap_or(0)).saturating_add(1))
                .saturating_add(UNITS_FOR_A_SET),
        )?;
        self.found.sort_from_by_key(first, |found| found.number);
        if self.frames.len() == 0 {
            self.found.join_neighbours(|before, next| {
                let again = before.number == next.number;
                if again {
                    *before = *next;
                }
                again
            });
            return Ok(true);
        }
        let mut objects = 0u64;
        let mut spaces = 0u64;
        let mut later: Option<u32> = None;
        for found in self.found.as_slice().iter().skip(first).rev() {
            if later != Some(found.number) {
                objects = objects.saturating_add(found.objects);
                spaces = spaces.saturating_add(found.spaces);
            }
            later = Some(found.number);
        }
        self.found.remove_range(first, self.found.len());
        if let Some(opened_by) = self.found.last_mut()
            && opened_by.form == Form::Sets
        {
            opened_by.objects = opened_by.objects.saturating_add(objects);
            opened_by.spaces = opened_by.spaces.saturating_add(spaces);
        }
        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Identities {
    pub at: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdentitiesOfAnObject {
    pub objects: Identities,
    pub spaces: Identities,
    pub contexts: Identities,
    pub set_at: u64,
}

pub fn identities_of(object: &Object<'_>, start: u64, end: u64) -> Read<IdentitiesOfAnObject> {
    let mut cursor = Cursor::between(object, start, end);
    let mut read = IdentitiesOfAnObject::default();
    let stream = |cursor: &mut Cursor<'_, '_>| -> Read<(Identities, u32)> {
        let header = cursor.u32()?;
        let identities = Identities {
            at: cursor.at(),
            count: u64::from(header & 0xff_ffff),
        };
        cursor.skip(identities.count.saturating_mul(4))?;
        Ok((identities, header >> 30))
    };
    let (objects, flags) = stream(&mut cursor)?;
    read.objects = objects;
    if flags & 0b10 == 0 {
        let (spaces, flags) = stream(&mut cursor)?;
        read.spaces = spaces;
        if flags & 0b01 != 0 {
            read.contexts = stream(&mut cursor)?.0;
        }
    }
    read.set_at = cursor.at();
    holds(cursor.at() <= end)?;
    Ok(read)
}
