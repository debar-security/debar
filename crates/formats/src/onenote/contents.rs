use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Read, Unread, first_byte_set, room_was_found};
use crate::onenote::object_space::charge_an_ordering;
use crate::onenote::package::{Grammar, Seen, read_package};
use crate::onenote::property_sets::{PropertySets, identities_of};
use crate::onenote::revision_store;

const LENGTH_OF_A_KIND: u64 = 4;
const PACKAGED_FORM_AT: u64 = 64;

pub struct Contents {
    windows: ChargedList<ObjectWindow>,
    pub damaged: bool,
    pub encrypted: bool,
}

impl Contents {
    pub fn of(object: &Object<'_>, memory: &BoundedMemory) -> Read<Self> {
        let mut contents = Self {
            windows: ChargedList::within(memory),
            damaged: false,
            encrypted: false,
        };
        if !contents.were_read_from_a_package(object, memory)? {
            revision_store::read_its_contents(object, memory, &mut contents)?;
        }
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
        let read = read_package(object, Grammar::OfTheFormat, &mut |seen| match seen {
            Seen::Element(_) => Ok(()),
            Seen::HeldWhole(window) => self.hold(window),
            Seen::KindOfAnObject(window) => {
                self.hold_what_is_not_padding(object, after(window, LENGTH_OF_A_KIND))
            }
            Seen::PropertiesOfAnObject(window) => {
                let used = match end_of_its_properties(object, window, &mut sets) {
                    Err(Unread::NotAsTheFormatHasIt) => 0,
                    end => end?.saturating_sub(window.offset),
                };
                self.hold_what_is_not_padding(object, after(window, used))
            }
        });
        let whole = match read.ended {
            Ok(()) => true,
            Err(Unread::NotAsTheFormatHasIt | Unread::LeavesTheReferenceWithoutAnAnswer) => false,
            Err(unread) => return Err(unread),
        };
        if !whole && read.at <= PACKAGED_FORM_AT {
            return Ok(false);
        }
        self.damaged |= !whole;
        self.hold_what_is_not_padding(
            object,
            ObjectWindow {
                offset: read.at,
                length: object.length().saturating_sub(read.at),
            },
        )?;
        Ok(true)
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

const fn after(window: ObjectWindow, used: u64) -> ObjectWindow {
    ObjectWindow {
        offset: window.offset.saturating_add(used),
        length: window.length.saturating_sub(used),
    }
}

fn end_of_its_properties(
    object: &Object<'_>,
    window: ObjectWindow,
    sets: &mut PropertySets,
) -> Read<u64> {
    let identities = identities_of(object, window.offset, window.end())?;
    sets.read(object, identities.set_at, window.end())
}
