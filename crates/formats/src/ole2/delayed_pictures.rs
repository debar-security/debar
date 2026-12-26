use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;

#[derive(Debug, Clone, Copy)]
struct DelayedPicture {
    at: u32,
    was_followed: bool,
}

pub struct DelayedPictures {
    listed: ChargedList<DelayedPicture>,
    are_in_order: bool,
}

impl DelayedPictures {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            listed: ChargedList::within(memory),
            are_in_order: true,
        }
    }

    #[must_use]
    pub fn noted(&mut self, at: u32) -> bool {
        self.are_in_order = false;
        self.listed.pushed(DelayedPicture {
            at,
            was_followed: false,
        })
    }

    pub fn put_in_order(&mut self) {
        if self.are_in_order {
            return;
        }
        self.listed.sort_by_key(|picture| picture.at);
        self.listed.join_neighbours(|before, next| {
            let is_the_same = before.at == next.at;
            before.was_followed |= is_the_same && next.was_followed;
            is_the_same
        });
        self.are_in_order = true;
    }

    pub fn listed_at(&mut self, at: u64) -> Option<&mut bool> {
        let at = u32::try_from(at).ok()?;
        let place = self
            .listed
            .as_slice()
            .binary_search_by_key(&at, |picture| picture.at)
            .ok()?;
        self.listed
            .get_mut(place)
            .map(|picture| &mut picture.was_followed)
    }

    pub fn one_was_not_followed(&self) -> bool {
        self.listed
            .as_slice()
            .iter()
            .any(|picture| !picture.was_followed)
    }
}

#[cfg(test)]
mod tests;
