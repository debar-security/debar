use std::iter::Peekable;
use std::slice::Iter;

use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Read, Unread, room_was_found};
use crate::onenote::contents::Contents;
use crate::onenote::object_space::charge_an_ordering;

const UNITS_FOR_A_STRETCH: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NamedBy {
    TheSection,
    WhatASaveLeftBehind,
    AMarkAlone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stretch {
    pub window: ObjectWindow,
    pub named: NamedBy,
}

#[derive(Debug, Clone, Copy)]
pub enum ReadOfIt {
    Nothing,
    This(ObjectWindow),
    All,
}

struct Entered {
    stretch: Stretch,
    read_from_its_start: bool,
}

pub struct Record {
    entered: ChargedList<Entered>,
    read: ChargedList<ObjectWindow>,
    kept_apart_up_to: usize,
}

pub struct Reading<'r> {
    record: &'r mut Record,
    stretch: Stretch,
}

impl Reading<'_> {
    pub fn read(&mut self, window: ObjectWindow) -> Read<()> {
        self.record.enters(self.stretch, ReadOfIt::This(window))
    }
}

impl Record {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            entered: ChargedList::within(memory),
            read: ChargedList::within(memory),
            kept_apart_up_to: 0,
        }
    }

    pub fn enters(&mut self, stretch: Stretch, read_of_it: ReadOfIt) -> Read<()> {
        let whole = stretch.window;
        let read = match read_of_it {
            ReadOfIt::Nothing => from_to(whole.offset, whole.offset),
            ReadOfIt::This(window) => from_to(
                window.offset.max(whole.offset),
                window.end().min(whole.end()),
            ),
            ReadOfIt::All => whole,
        };
        let read_from_its_start = read.length > 0 && read.offset == whole.offset;
        match self.entered.last_mut() {
            Some(last) if last.stretch == stretch => {
                last.read_from_its_start |= read_from_its_start;
            }
            _ => room_was_found(self.entered.pushed(Entered {
                stretch,
                read_from_its_start,
            }))?,
        }
        if read.length == 0 {
            return Ok(());
        }
        if self.read.len() > self.kept_apart_up_to
            && let Some(last) = self.read.last_mut()
            && last.end() == read.offset
        {
            last.length = last.length.saturating_add(read.length);
            return Ok(());
        }
        room_was_found(self.read.pushed(read))
    }

    pub const fn reading(&mut self, stretch: Stretch) -> Reading<'_> {
        Reading {
            record: self,
            stretch,
        }
    }

    pub fn enters_what_reads_whole(
        &mut self,
        stretch: Stretch,
        read: impl FnOnce(&mut Reading<'_>) -> Read<()>,
    ) -> Read<bool> {
        self.enters(stretch, ReadOfIt::Nothing)?;
        let read_from_its_start_before = self
            .entered
            .last_mut()
            .is_some_and(|last| last.read_from_its_start);
        let read_before = self.read.len();
        self.kept_apart_up_to = read_before;
        match read(&mut self.reading(stretch)) {
            Ok(()) => Ok(true),
            Err(Unread::NotAsTheFormatHasIt) => {
                self.read.remove_range(read_before, self.read.len());
                if let Some(last) = self.entered.last_mut() {
                    last.read_from_its_start = read_from_its_start_before;
                }
                Ok(false)
            }
            Err(unread) => Err(unread),
        }
    }

    pub fn hand_on_the_rest(
        &mut self,
        object: &Object<'_>,
        of: ObjectWindow,
        contents: &mut Contents,
    ) -> Read<()> {
        self.put_in_order(object)?;
        let mut rest = Rest {
            read: self.read.as_slice().iter().peekable(),
            at: of.offset,
        };
        let mut entered_up_to = 0;
        let mut the_section_names_up_to = 0;
        let mut handed_on_again = 0u64;
        for Entered {
            stretch: Stretch { window, named },
            read_from_its_start,
        } in self.entered.as_slice()
        {
            let end = window.end();
            contents.damaged |= match named {
                NamedBy::TheSection => {
                    window.offset < the_section_names_up_to || end > object.length()
                }
                NamedBy::AMarkAlone => {
                    window.offset < the_section_names_up_to && end > the_section_names_up_to
                }
                NamedBy::WhatASaveLeftBehind => false,
            };
            if window.offset > entered_up_to {
                rest.hand_on_up_to(entered_up_to.min(of.end()), object, contents)?;
            }
            rest.hand_on_up_to(window.offset.min(of.end()), object, contents)?;
            if !read_from_its_start && rest.goes_on_past(window.offset) {
                let again = from_to(window.offset, end.min(of.end()));
                handed_on_again = handed_on_again.saturating_add(again.length);
                if handed_on_again > object.length() {
                    contents.damaged = true;
                } else {
                    contents.hold_what_is_not_padding(object, again)?;
                }
            }
            entered_up_to = end.max(entered_up_to);
            if *named == NamedBy::TheSection {
                the_section_names_up_to = end.max(the_section_names_up_to);
            }
        }
        rest.hand_on_up_to(entered_up_to.min(of.end()), object, contents)?;
        rest.hand_on_up_to(of.end(), object, contents)?;
        self.entered.clear();
        self.read.clear();
        self.kept_apart_up_to = 0;
        Ok(())
    }

    fn put_in_order(&mut self, object: &Object<'_>) -> Read<()> {
        charge_an_ordering(&object.work(), self.entered.len())?;
        charge_an_ordering(&object.work(), self.read.len())?;
        self.entered.sort_by_key(|entered| {
            let Stretch { window, named } = entered.stretch;
            (window.offset, std::cmp::Reverse(window.length), named)
        });
        self.entered.join_neighbours(|before, next| {
            let again = before.stretch.window == next.stretch.window;
            if again {
                before.read_from_its_start |= next.read_from_its_start;
            }
            again
        });
        self.read.sort_by_key(|window| window.offset);
        Ok(())
    }
}

struct Rest<'a> {
    read: Peekable<Iter<'a, ObjectWindow>>,
    at: u64,
}

impl Rest<'_> {
    fn goes_on_past(&mut self, start: u64) -> bool {
        self.at > start
            || self
                .read
                .peek()
                .is_some_and(|window| window.offset == start)
    }

    fn hand_on_up_to(
        &mut self,
        end: u64,
        object: &Object<'_>,
        contents: &mut Contents,
    ) -> Read<()> {
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_STRETCH)?;
        while self.at < end {
            object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_STRETCH)?;
            let Some(window) = self.read.next_if(|window| window.offset < end) else {
                contents.hold_what_is_not_padding(object, from_to(self.at, end))?;
                self.at = end;
                break;
            };
            contents.hold_what_is_not_padding(object, from_to(self.at, window.offset))?;
            self.at = self.at.max(window.end());
        }
        Ok(())
    }
}

pub const fn from_to(start: u64, end: u64) -> ObjectWindow {
    ObjectWindow {
        offset: start,
        length: end.saturating_sub(start),
    }
}
