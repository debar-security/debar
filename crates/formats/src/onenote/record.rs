use std::iter::Peekable;
use std::slice::Iter;

use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Read, room_was_found};
use crate::onenote::contents::Contents;
use crate::onenote::object_space::charge_an_ordering;

const UNITS_FOR_A_STRETCH: u64 = 2;

pub struct Record {
    named: ChargedList<ObjectWindow>,
    accounted_for: ChargedList<ObjectWindow>,
    kept_apart_up_to: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct Point(usize);

impl Record {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            named: ChargedList::within(memory),
            accounted_for: ChargedList::within(memory),
            kept_apart_up_to: 0,
        }
    }

    pub fn names(&mut self, stretch: ObjectWindow) -> Read<()> {
        room_was_found(self.named.pushed(stretch))
    }

    pub fn accounts_for(&mut self, window: ObjectWindow) -> Read<()> {
        if window.length == 0 {
            return Ok(());
        }
        if self.accounted_for.len() > self.kept_apart_up_to
            && let Some(last) = self.accounted_for.last_mut()
            && last.end() == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return Ok(());
        }
        room_was_found(self.accounted_for.pushed(window))
    }

    pub fn point(&mut self) -> Point {
        self.kept_apart_up_to = self.accounted_for.len();
        Point(self.kept_apart_up_to)
    }

    pub fn forget_since(&mut self, point: Point) {
        self.accounted_for
            .remove_range(point.0, self.accounted_for.len());
    }

    pub fn hand_on_the_rest(
        &mut self,
        object: &Object<'_>,
        of: ObjectWindow,
        contents: &mut Contents,
    ) -> Read<()> {
        charge_an_ordering(&object.work(), self.named.len())?;
        charge_an_ordering(&object.work(), self.accounted_for.len())?;
        self.named
            .sort_by_key(|stretch| (stretch.offset, std::cmp::Reverse(stretch.length)));
        self.named.join_neighbours(|before, next| before == next);
        self.accounted_for.sort_by_key(|window| window.offset);
        let mut rest = Rest {
            accounted_for: self.accounted_for.as_slice().iter().peekable(),
            at: of.offset,
        };
        let mut named_up_to = 0;
        for stretch in self.named.as_slice() {
            contents.damaged |= stretch.offset < named_up_to || stretch.end() > object.length();
            if stretch.offset > named_up_to {
                rest.hand_on_up_to(named_up_to.min(of.end()), object, contents)?;
            }
            rest.hand_on_up_to(stretch.offset.min(of.end()), object, contents)?;
            named_up_to = stretch.end().max(named_up_to);
        }
        rest.hand_on_up_to(named_up_to.min(of.end()), object, contents)?;
        rest.hand_on_up_to(of.end(), object, contents)?;
        self.named.clear();
        self.accounted_for.clear();
        self.kept_apart_up_to = 0;
        Ok(())
    }
}

struct Rest<'a> {
    accounted_for: Peekable<Iter<'a, ObjectWindow>>,
    at: u64,
}

impl Rest<'_> {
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
            let Some(window) = self.accounted_for.next_if(|window| window.offset < end) else {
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
