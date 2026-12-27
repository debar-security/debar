use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

pub const HELD_AT_ONCE: usize = 16 * 1024;
const BYTES_PARSED_FOR_A_UNIT: u64 = 3;

pub struct XmlBytes<'o> {
    object: Object<'o>,
    held: Vec<u8>,
    held_from: u64,
    at: usize,
    ends_at: u64,
}

impl<'o> XmlBytes<'o> {
    pub fn new(object: Object<'o>, from: u64, ends_at: u64) -> Self {
        let ends_at = ends_at.min(object.length());
        Self {
            object,
            held: Vec::new(),
            held_from: from.min(ends_at),
            at: 0,
            ends_at,
        }
    }

    pub const fn object(&self) -> &Object<'o> {
        &self.object
    }

    pub const fn bytes_held(&self) -> usize {
        self.held.capacity()
    }

    pub const fn ends_at(&self) -> u64 {
        self.ends_at
    }

    pub fn position(&self) -> u64 {
        self.held_from
            .saturating_add(u64::try_from(self.at).unwrap_or(u64::MAX))
    }

    pub fn is_at_the_end(&self) -> bool {
        self.position() >= self.ends_at
    }

    pub fn work(&self) -> WorkMeter {
        self.object.work()
    }

    pub fn charge(&self, units: u64) -> Result<(), InputError> {
        self.object.work().charge_within_the_budget(units)
    }

    pub fn go_to(&mut self, position: u64) {
        let held_at = position
            .checked_sub(self.held_from)
            .and_then(|at| usize::try_from(at).ok())
            .filter(|at| *at <= self.held.len());
        if let Some(at) = held_at {
            self.at = at;
            return;
        }
        self.held_from = position.min(self.ends_at);
        self.held.clear();
        self.at = 0;
    }

    pub fn rest(&mut self) -> Result<&[u8], InputError> {
        if self.at >= self.held.len() {
            self.read_on()?;
        }
        Ok(self.held.get(self.at..).unwrap_or_default())
    }

    pub fn peek(&mut self) -> Result<Option<u8>, InputError> {
        if let Some(byte) = self.held.get(self.at) {
            return Ok(Some(*byte));
        }
        Ok(self.rest()?.first().copied())
    }

    pub fn at_least(&mut self, wanted: usize) -> Result<&[u8], InputError> {
        if self.held.len().saturating_sub(self.at) < wanted {
            self.read_on()?;
        }
        Ok(self.held.get(self.at..).unwrap_or_default())
    }

    pub fn pass(&mut self, passed: usize) {
        self.at = self.at.saturating_add(passed).min(self.held.len());
    }

    pub fn held_between(&self, from: u64, to: u64) -> Option<&[u8]> {
        let from = usize::try_from(from.checked_sub(self.held_from)?).ok()?;
        let to = usize::try_from(to.checked_sub(self.held_from)?).ok()?;
        self.held.get(from..to)
    }

    pub fn pass_if_next(&mut self, wanted: &[u8]) -> Result<bool, InputError> {
        let next = self.at_least(wanted.len())?.starts_with(wanted);
        if next {
            self.pass(wanted.len());
        }
        Ok(next)
    }

    fn read_on(&mut self) -> Result<(), InputError> {
        let position = self.position();
        self.held.drain(..self.at);
        self.at = 0;
        self.held_from = position;
        let kept = self.held.len();
        let read_from = position.saturating_add(self.held.length());
        let length = usize::try_from(self.ends_at.saturating_sub(read_from))
            .unwrap_or(usize::MAX)
            .min(HELD_AT_ONCE.saturating_sub(kept));
        if length == 0 {
            return Ok(());
        }
        self.held.resize(kept.saturating_add(length), 0);
        self.object.work().charge_within_the_budget(
            u64::try_from(length)
                .unwrap_or(u64::MAX)
                .div_ceil(BYTES_PARSED_FOR_A_UNIT),
        )?;
        let into = self.held.get_mut(kept..).unwrap_or_default();
        self.object.read_at(read_from, into)
    }
}
