use std::collections::BTreeMap;

use crate::executable_layout::version_information::version_blocks::SHORTEST_BLOCK_REMAINDER;

#[derive(Default)]
pub struct StringChains {
    places: BTreeMap<u64, Place>,
    chains: Vec<Chain>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Place {
    chain: usize,
    strings_before: usize,
}

struct Chain {
    first: u64,
    ends: Vec<u64>,
    after: AfterTheChain,
}

#[derive(Clone, Copy)]
enum AfterTheChain {
    NotRead,
    NoString,
    Joins(Place),
}

#[derive(Clone, Copy)]
pub enum Walked {
    Finished,
    Stopped,
}

pub enum Followed {
    ToItsEnd(Walked),
    ToAnUnreadString(u64),
    Into(Place),
}

impl StringChains {
    pub fn place_of(&mut self, string: u64) -> Place {
        let next = Place {
            chain: self.chains.len(),
            strings_before: 0,
        };
        let place = *self.places.entry(string).or_insert(next);
        if place == next {
            self.chains.push(Chain {
                first: string,
                ends: Vec::new(),
                after: AfterTheChain::NotRead,
            });
        }
        place
    }

    pub fn followed(&self, from: Place, end: u64) -> Followed {
        let Some(chain) = self.chains.get(from.chain) else {
            return Followed::ToItsEnd(Walked::Stopped);
        };
        let ahead = chain.ends.get(from.strings_before..).unwrap_or_default();
        let passed = ahead.partition_point(|string_end| *string_end <= end);
        let reached = chain.string_after(from.strings_before.saturating_add(passed));
        if end.saturating_sub(reached) <= SHORTEST_BLOCK_REMAINDER {
            return Followed::ToItsEnd(Walked::Finished);
        }
        if passed < ahead.len() {
            return Followed::ToItsEnd(Walked::Stopped);
        }
        match chain.after {
            AfterTheChain::NotRead => Followed::ToAnUnreadString(reached),
            AfterTheChain::NoString => Followed::ToItsEnd(Walked::Stopped),
            AfterTheChain::Joins(place) => Followed::Into(place),
        }
    }

    pub fn no_string_follows(&mut self, last: Place) {
        if let Some(chain) = self.chains.get_mut(last.chain) {
            chain.after = AfterTheChain::NoString;
        }
    }

    pub fn a_string_follows(&mut self, last: Place, length: u64) -> Place {
        let Some(chain) = self.chains.get_mut(last.chain) else {
            return last;
        };
        let end = chain.string_after(chain.ends.len()).saturating_add(length);
        chain.ends.push(end);
        let after_it = Place {
            chain: last.chain,
            strings_before: chain.ends.len(),
        };
        let place = *self.places.entry(end).or_insert(after_it);
        if place != after_it {
            chain.after = AfterTheChain::Joins(place);
        }
        place
    }
}

impl Chain {
    fn string_after(&self, strings: usize) -> u64 {
        strings
            .checked_sub(1)
            .and_then(|last| self.ends.get(last))
            .copied()
            .unwrap_or(self.first)
    }
}
