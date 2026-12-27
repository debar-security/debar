use debar_platform::input::ObjectBytes;

use crate::after_an_archives_end::start_of_the_disk_marked_at;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    AsAPackage,
    ToBeKeptOnADisk,
}

pub struct Contents {
    windows: ChargedList<ObjectWindow>,
    pub damaged: bool,
    pub encrypted: bool,
    pub in_pieces: bool,
    pub written: Written,
    properties: Properties,
}

impl Contents {
    pub fn of(object: &Object<'_>, memory: &BoundedMemory) -> Read<Self> {
        let mut contents = Self {
            windows: ChargedList::within(memory),
            damaged: false,
            encrypted: false,
            in_pieces: false,
            written: Written::ToBeKeptOnADisk,
            properties: Properties::AllRead,
        };
        if contents.were_read_from_a_package(object, memory)? && says_it_is_a_package(object)? {
            contents.written = Written::AsAPackage;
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

    fn hold(&mut self, window: ObjectWindow) -> Read<()> {
        room_was_found(window.length == 0 || self.windows.pushed(window))
    }

    fn were_read_from_a_package(
        &mut self,
        object: &Object<'_>,
        memory: &BoundedMemory,
    ) -> Read<bool> {
        let mut sets = PropertySets::within(memory);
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
            Seen::PartsNotAsDeclared => {
                self.damaged = true;
                Ok(())
            }
            Seen::HeldWhole(window) => self.hold(window),
            Seen::KindOfAnObject(window) => {
                self.hold_what_is_not_padding(object, after(window, LENGTH_OF_A_KIND))
            }
            Seen::PropertiesOfAnObject(window) => {
                match self.read_properties(object, window, &mut sets) {
                    Ok(end) => {
                        let read = end.saturating_sub(window.offset);
                        self.hold_what_is_not_padding(object, after(window, read))
                    }
                    Err(Unread::NotAsTheFormatHasIt) => {
                        self.properties = Properties::SomeNotAsTheFormatHasThem;
                        self.hold_what_is_not_padding(object, window)
                    }
                    Err(unread) => Err(unread),
                }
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

    fn read_properties(
        &mut self,
        object: &Object<'_>,
        window: ObjectWindow,
        sets: &mut PropertySets,
    ) -> Read<u64> {
        let identities = identities_of(object, window.offset, window.end())?;
        for stream in [identities.objects, identities.spaces, identities.contexts] {
            let listed = ObjectWindow {
                offset: stream.at,
                length: stream.count.saturating_mul(LENGTH_OF_AN_IDENTITY),
            };
            if listed.length >= SHORTEST_VALUE_SCANNED
                && !are_short_identities(object, listed.offset, listed.length)?
            {
                self.hold(listed)?;
            }
        }
        sets.read_with_each_value(object, identities.set_at, window.end(), &mut |value| {
            if value.length >= SHORTEST_VALUE_SCANNED
                && !is_text_of_two_byte_characters(object, value.offset, value.length)?
            {
                self.hold(value)?;
            }
            Ok(())
        })
    }

    fn hold_what_is_not_padding(&mut self, object: &Object<'_>, window: ObjectWindow) -> Read<()> {
        match first_byte_set(object, window.offset, window.end())? {
            Some(found) => {
                let start =
                    start_of_the_disk_marked_at(object, found, window.offset)?.unwrap_or(found);
                self.hold(after(window, start.saturating_sub(window.offset)))
            }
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
