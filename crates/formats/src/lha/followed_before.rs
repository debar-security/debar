use std::collections::BTreeMap;

use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::crc16::Crc16;
use crate::object::Object;

const ENTRIES_REMEMBERED: u64 = 65_536;
const STEPS_BETWEEN_ENTRIES: u64 = 64;
const FEWEST_BYTES_OF_AN_EXTENSION: u64 = 3;
const BYTES_BETWEEN_DIGESTS: u64 = 1024;
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 4;
const UNITS_TO_JOIN_DIGESTS: u64 = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub at: u64,
    pub size: u32,
    pub size_is_as_written: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Checks {
    #[default]
    None,
    One {
        at: u64,
    },
    More,
}

impl Checks {
    pub const fn and(self, later: Self) -> Self {
        match (self, later) {
            (first, Self::None) => first,
            (Self::None, later) => later,
            _ => Self::More,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Followed {
    pub to: Link,
    pub checks: Checks,
}

pub struct ChainsFollowed {
    steps_between_entries: u64,
    of_small_sizes: BTreeMap<u64, Followed>,
    of_large_sizes: BTreeMap<u64, Followed>,
}

impl ChainsFollowed {
    fn in_an_archive_of(length: u64) -> Self {
        let most_steps = (length / FEWEST_BYTES_OF_AN_EXTENSION).saturating_mul(2);
        Self {
            steps_between_entries: (most_steps / ENTRIES_REMEMBERED).max(STEPS_BETWEEN_ENTRIES),
            of_small_sizes: BTreeMap::new(),
            of_large_sizes: BTreeMap::new(),
        }
    }

    pub const fn steps_between_entries(&self) -> u64 {
        self.steps_between_entries
    }

    pub fn from(&self, sizes_are_large: bool, at: u64) -> Option<Followed> {
        let chains = if sizes_are_large {
            &self.of_large_sizes
        } else {
            &self.of_small_sizes
        };
        chains.get(&at).copied()
    }

    pub fn remember(&mut self, sizes_are_large: bool, passed: &[(u64, Checks)], to: Link) {
        let chains = if sizes_are_large {
            &mut self.of_large_sizes
        } else {
            &mut self.of_small_sizes
        };
        let mut checks = Checks::None;
        for (at, checks_to_the_next) in passed.iter().rev() {
            checks = checks_to_the_next.and(checks);
            chains.insert(*at, Followed { to, checks });
        }
    }
}

pub struct Digests {
    from: u64,
    up_to_each: Vec<Crc16>,
    last: Crc16,
}

impl Digests {
    const fn none() -> Self {
        Self {
            from: 0,
            up_to_each: Vec::new(),
            last: Crc16::nothing(),
        }
    }

    pub fn between(
        &mut self,
        archive: &Object<'_>,
        from: u64,
        to: u64,
    ) -> Result<Crc16, InputError> {
        archive
            .work()
            .charge_within_the_budget(UNITS_TO_JOIN_DIGESTS)?;
        if to.saturating_sub(from) <= BYTES_BETWEEN_DIGESTS {
            return digested_from(Crc16::default(), archive, from, to);
        }
        if self.up_to_each.is_empty() {
            self.from = from;
            self.up_to_each.push(Crc16::default());
        }
        let before = self.up_to(archive, from)?;
        let all = self.up_to(archive, to)?;
        Ok(all.without(before.followed_by_blanks(to.saturating_sub(from))))
    }

    fn up_to(&mut self, archive: &Object<'_>, at: u64) -> Result<Crc16, InputError> {
        let index = at.saturating_sub(self.from) / BYTES_BETWEEN_DIGESTS;
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        while self.up_to_each.len() <= index {
            let from = self.place_of(self.up_to_each.len().saturating_sub(1));
            self.last = digested_from(
                self.last,
                archive,
                from,
                from.saturating_add(BYTES_BETWEEN_DIGESTS),
            )?;
            self.up_to_each.push(self.last);
        }
        let so_far = self.up_to_each.get(index).copied().unwrap_or_default();
        digested_from(so_far, archive, self.place_of(index), at)
    }

    fn place_of(&self, index: usize) -> u64 {
        u64::try_from(index)
            .unwrap_or(u64::MAX)
            .saturating_mul(BYTES_BETWEEN_DIGESTS)
            .saturating_add(self.from)
    }
}

pub fn digested_from(
    mut crc: Crc16,
    archive: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<Crc16, InputError> {
    let mut piece = Vec::new();
    let mut at = from;
    while at < to {
        let length = to.saturating_sub(at).min(BYTES_BETWEEN_DIGESTS);
        archive
            .work()
            .charge_within_the_budget(length.div_ceil(BYTES_DIGESTED_FOR_A_UNIT))?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        crc.update(&piece);
        at = at.saturating_add(length);
    }
    Ok(crc)
}

pub struct FollowedBefore {
    pub chains: ChainsFollowed,
    pub digests: Digests,
}

impl FollowedBefore {
    pub fn in_an_archive_of(length: u64) -> Self {
        Self {
            chains: ChainsFollowed::in_an_archive_of(length),
            digests: Digests::none(),
        }
    }
}
