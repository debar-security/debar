use crate::module::ModuleError;
use crate::object::Object;

const VALUES: usize = 256;
const PLACES_AND_COUNTS_SET_ANEW: usize = 2 * VALUES;
const PLACES_OF_ONE_COUNT_SET_ANEW: u8 = 32;
const COUNT_SET_ANEW_AT_THE_FRONT: u8 = 7;

#[derive(Clone)]
pub struct UseOrder {
    values: [u8; VALUES],
    uses: [u8; VALUES],
    highest_count: u8,
}

impl UseOrder {
    pub fn rising(highest_count: u8) -> Self {
        Self {
            values: every_value(),
            uses: [0; VALUES],
            highest_count,
        }
    }

    pub fn zero_then_falling(highest_count: u8) -> Self {
        Self {
            values: every_value().map(u8::wrapping_neg),
            ..Self::rising(highest_count)
        }
    }

    pub fn use_at(&mut self, place: u8, packed: &Object<'_>) -> Result<u8, ModuleError> {
        if self.count_at(place) == self.highest_count {
            self.count_anew(packed)?;
        }
        let count = self.count_at(place);
        let place = usize::from(place);
        let first_of_the_count = self
            .uses
            .get(..=place)
            .unwrap_or_default()
            .partition_point(|earlier| *earlier > count);
        let value = self.values.get(place).copied().unwrap_or(0);
        self.values.swap(first_of_the_count, place);
        if let Some(uses) = self.uses.get_mut(first_of_the_count) {
            *uses = count.saturating_add(1);
        }
        Ok(value)
    }

    pub fn count_anew(&mut self, packed: &Object<'_>) -> Result<(), ModuleError> {
        packed.charge_decoded(PLACES_AND_COUNTS_SET_ANEW)?;
        for (uses, place) in self.uses.iter_mut().zip(0..=u8::MAX) {
            *uses =
                COUNT_SET_ANEW_AT_THE_FRONT.saturating_sub(place / PLACES_OF_ONE_COUNT_SET_ANEW);
        }
        Ok(())
    }

    fn count_at(&self, place: u8) -> u8 {
        self.uses.get(usize::from(place)).copied().unwrap_or(0)
    }
}

#[derive(Clone)]
pub struct StepwiseOrder {
    values: [u8; VALUES],
}

impl StepwiseOrder {
    pub fn rising() -> Self {
        Self {
            values: every_value(),
        }
    }

    pub fn use_at(&mut self, place: u8) -> u8 {
        let value = self.values.get(usize::from(place)).copied().unwrap_or(0);
        if let Some(before) = place.checked_sub(1) {
            self.values.swap(usize::from(before), usize::from(place));
        }
        value
    }
}

fn every_value() -> [u8; VALUES] {
    let mut values = [0; VALUES];
    for (held, value) in values.iter_mut().zip(0..=u8::MAX) {
        *held = value;
    }
    values
}
