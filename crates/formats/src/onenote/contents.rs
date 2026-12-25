use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{
    Cursor, Id, Read, Unread, are_short_identities, first_byte_set, is_text_of_two_byte_characters,
    room_was_found,
};
use crate::onenote::object_space::{charge_a_look_up, charge_an_ordering};
use crate::onenote::package::{Element, ElementKind, Grammar, Seen, read_package};
use crate::onenote::property_sets::{PropertySets, identities_of};
use crate::onenote::record::{NamedBy, Reading, Record, Stretch, from_to};
use crate::onenote::revision_store;

const LENGTH_OF_A_KIND: u64 = 4;
const LENGTH_OF_AN_IDENTITY: u64 = 4;
const PACKAGED_FORM_AT: u64 = 64;
const FORM_AT: u64 = 48;
const SHORTEST_VALUE_SCANNED: u64 = 64;
const PACKAGED_FORM: [u8; 16] = [
    0x2f, 0xe9, 0x8d, 0x63, 0xd4, 0xa6, 0xc1, 0x4b, 0x9a, 0x36, 0xb3, 0xfc, 0x25, 0x11, 0xa5, 0xb7,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Properties {
    AllRead,
    SomeNotAsTheFormatHasThem,
}

pub struct Contents {
    windows: ChargedList<ObjectWindow>,
    pub damaged: bool,
    pub encrypted: bool,
    pub in_pieces: bool,
    properties: Properties,
}

impl Contents {
    pub fn of(object: &Object<'_>, memory: &BoundedMemory) -> Read<Self> {
        let mut contents = Self {
            windows: ChargedList::within(memory),
            damaged: false,
            encrypted: false,
            in_pieces: false,
            properties: Properties::AllRead,
        };
        let read = contents.were_read_from_a_package(object, memory)?;
        if !read || !says_it_is_a_package(object)? {
            revision_store::read_its_contents(object, memory, &mut contents)?;
        }
        contents.damaged |= contents.properties != Properties::AllRead && !contents.encrypted;
        charge_an_ordering(&object.work(), contents.windows.len())?;
        contents
            .windows
            .sort_by_key(|window| (window.offset, window.length));
        contents
            .windows
            .join_neighbours(|before, next| before == next);
        Ok(contents)
    }

    pub fn as_slice(&self) -> &[ObjectWindow] {
        self.windows.as_slice()
    }

    pub fn hold(&mut self, window: ObjectWindow) -> Read<()> {
        room_was_found(window.length == 0 || self.windows.pushed(window))
    }

    fn were_read_from_a_package(
        &mut self,
        object: &Object<'_>,
        memory: &BoundedMemory,
    ) -> Read<bool> {
        let mut sets = PropertySets::within(memory);
        let mut record = Record::within(memory);
        let mut named = ChargedList::within(memory);
        let mut blobs = ChargedList::within(memory);
        let read = read_package(object, Grammar::OfTheFormat, &mut |seen| match seen {
            Seen::Element(Element {
                kind: ElementKind::Blob,
                id,
                ..
            }) => room_was_found(blobs.pushed(id)),
            Seen::Element(_) => Ok(()),
            Seen::NamedBlob(id) => room_was_found(named.pushed(id)),
            Seen::KeyOfAPassword => {
                self.encrypted = true;
                Ok(())
            }
            Seen::PieceOfAnElement(window) => {
                self.in_pieces = true;
                self.hold(window)
            }
            Seen::HeldWhole(window) => self.hold(window),
            Seen::KindOfAnObject(window) => {
                self.hold_what_is_not_padding(object, after(window, LENGTH_OF_A_KIND))
            }
            Seen::PropertiesOfAnObject(window) => {
                let stretch = Stretch {
                    window,
                    named: NamedBy::TheSection,
                };
                self.read_properties(object, stretch, &mut sets, &mut record)?;
                record.hand_on_the_rest(object, window, self)
            }
        });
        let whole = match read.ended {
            Ok(()) => true,
            Err(
                Unread::NotAsTheFormatHasIt
                | Unread::LeavesTheReferenceWithoutAnAnswer
                | Unread::TheSameTooOften,
            ) => false,
            Err(unread) => return Err(unread),
        };
        if !whole && read.at <= PACKAGED_FORM_AT {
            return Ok(false);
        }
        self.damaged |= !whole || !self.in_pieces && !all_are_there(object, &named, &mut blobs)?;
        self.hold_what_is_not_padding(
            object,
            ObjectWindow {
                offset: read.at,
                length: object.length().saturating_sub(read.at),
            },
        )?;
        Ok(true)
    }

    pub fn read_properties(
        &mut self,
        object: &Object<'_>,
        stretch: Stretch,
        sets: &mut PropertySets,
        record: &mut Record,
    ) -> Read<()> {
        let read = record.enters_what_reads_whole(stretch, |reading| {
            self.read_properties_as_the_format_has_them(object, stretch.window, sets, reading)
        })?;
        if !read && stretch.named == NamedBy::TheSection {
            self.properties = Properties::SomeNotAsTheFormatHasThem;
        }
        Ok(())
    }

    fn read_properties_as_the_format_has_them(
        &mut self,
        object: &Object<'_>,
        window: ObjectWindow,
        sets: &mut PropertySets,
        reading: &mut Reading<'_>,
    ) -> Read<()> {
        let identities = identities_of(object, window.offset, window.end())?;
        let mut read_up_to = window.offset;
        for stream in [identities.objects, identities.spaces, identities.contexts] {
            if stream.count > 0 {
                reading.read(from_to(read_up_to, stream.at))?;
                let listed = ObjectWindow {
                    offset: stream.at,
                    length: stream.count.saturating_mul(LENGTH_OF_AN_IDENTITY),
                };
                if listed.length >= SHORTEST_VALUE_SCANNED
                    && !are_short_identities(object, listed.offset, listed.length)?
                {
                    self.hold(listed)?;
                }
                reading.read(listed)?;
                read_up_to = listed.end();
            }
        }
        let end =
            sets.read_with_each_value(object, identities.set_at, window.end(), &mut |value| {
                reading.read(from_to(read_up_to, value.offset))?;
                read_up_to = value.end();
                self.hold_a_field(object, value, reading)
            })?;
        reading.read(from_to(read_up_to, end))
    }

    pub fn hold_a_field(
        &mut self,
        object: &Object<'_>,
        field: ObjectWindow,
        reading: &mut Reading<'_>,
    ) -> Read<()> {
        if field.length >= SHORTEST_VALUE_SCANNED
            && !is_text_of_two_byte_characters(object, field.offset, field.length)?
        {
            self.hold(field)?;
        }
        reading.read(field)
    }

    pub fn hold_what_is_not_padding(
        &mut self,
        object: &Object<'_>,
        window: ObjectWindow,
    ) -> Read<()> {
        match first_byte_set(object, window.offset, window.end())? {
            Some(start) => self.hold(after(window, start.saturating_sub(window.offset))),
            None => Ok(()),
        }
    }
}

fn says_it_is_a_package(object: &Object<'_>) -> Read<bool> {
    let form: [u8; 16] = Cursor::between(object, FORM_AT, u64::MAX).take()?;
    Ok(form == PACKAGED_FORM)
}

fn all_are_there(
    object: &Object<'_>,
    named: &ChargedList<Id>,
    blobs: &mut ChargedList<Id>,
) -> Read<bool> {
    charge_an_ordering(&object.work(), blobs.len())?;
    blobs.sort_by_key(|id| *id);
    for id in named.as_slice() {
        charge_a_look_up(&object.work(), blobs.len())?;
        if blobs.as_slice().binary_search(id).is_err() {
            return Ok(false);
        }
    }
    Ok(true)
}

const fn after(window: ObjectWindow, used: u64) -> ObjectWindow {
    ObjectWindow {
        offset: window.offset.saturating_add(used),
        length: window.length.saturating_sub(used),
    }
}
