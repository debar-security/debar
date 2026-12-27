use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const BYTES_HELD_FOR_A_UNIT: u64 = 1024;

pub struct ReadAhead<'o> {
    object: Object<'o>,
    held: Vec<u8>,
    starts_at: u64,
    most_held: u64,
}

impl<'o> ReadAhead<'o> {
    pub const fn of(object: Object<'o>, most_held: u64) -> Self {
        Self {
            object,
            held: Vec::new(),
            starts_at: 0,
            most_held,
        }
    }

    pub fn length(&self) -> u64 {
        self.object.length()
    }

    pub fn charge(&self, units: u64) -> Result<(), InputError> {
        self.object.work().charge_within_the_budget(units)
    }

    pub fn exactly(&mut self, at: u64, length: u64) -> Result<Option<&[u8]>, InputError> {
        if length > self.object.length().saturating_sub(at) {
            return Ok(None);
        }
        if self.held_from(at).is_none_or(|held| held < length) {
            self.refill(at)?;
        }
        Ok(self.held_after(at).get(..as_length(length)))
    }

    pub fn as_much_as_is_held(&self, at: u64) -> &[u8] {
        self.held_after(at)
    }

    pub fn refill(&mut self, at: u64) -> Result<(), InputError> {
        self.refill_with(self.most_held, at)
    }

    pub fn refill_with(&mut self, most: u64, at: u64) -> Result<(), InputError> {
        let length = self.object.length().saturating_sub(at).min(most);
        self.object
            .work()
            .charge_within_the_budget(length.div_ceil(BYTES_HELD_FOR_A_UNIT))?;
        self.held.resize(as_length(length), 0);
        self.starts_at = at;
        self.object.read_at(at, &mut self.held)
    }

    pub fn let_go_of_more_than_it_reads_at_once(&mut self) {
        if self.held.len() > as_length(self.most_held) {
            self.held = Vec::new();
        }
    }

    fn held_from(&self, at: u64) -> Option<u64> {
        let skipped = at.checked_sub(self.starts_at)?;
        u64::try_from(self.held.len()).ok()?.checked_sub(skipped)
    }

    fn held_after(&self, at: u64) -> &[u8] {
        at.checked_sub(self.starts_at)
            .and_then(|skipped| self.held.get(as_length(skipped)..))
            .unwrap_or_default()
    }
}

fn as_length(length: u64) -> usize {
    usize::try_from(length).unwrap_or(usize::MAX)
}
