use debar_platform::input::InputError;

use crate::rar::rar_bits::PackedBits;

pub static LENGTH_SLOTS: Slots<28> = Slots::of_widths(length_widths());
pub static SHORT_DISTANCE_SLOTS: Slots<8> = Slots::of_widths([2, 2, 3, 4, 5, 6, 6, 6]);
pub static DISTANCE_SLOTS: Slots<60> = Slots::of_widths(distance_widths());

pub struct Slots<const COUNT: usize> {
    slots: [Slot; COUNT],
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub base: u32,
    pub extra_bits: u32,
}

impl Slot {
    pub fn value(self, bits: &mut PackedBits<'_>) -> Result<u32, InputError> {
        Ok(self.base.wrapping_add(bits.bits(self.extra_bits)?))
    }
}

impl<const COUNT: usize> Slots<COUNT> {
    const fn of_widths(widths: [u32; COUNT]) -> Self {
        let mut slots = [Slot {
            base: 0,
            extra_bits: 0,
        }; COUNT];
        let mut unset: &mut [Slot] = &mut slots;
        let mut widths: &[u32] = &widths;
        let mut base = 0u32;
        while let (Some((slot, later)), Some((width, later_widths))) =
            (unset.split_first_mut(), widths.split_first())
        {
            *slot = Slot {
                base,
                extra_bits: *width,
            };
            base = base.saturating_add(1 << *width);
            unset = later;
            widths = later_widths;
        }
        Self { slots }
    }

    pub const fn highest_value(&self) -> u32 {
        match self.slots.last() {
            Some(last) => last
                .base
                .saturating_add(1 << last.extra_bits)
                .saturating_sub(1),
            None => 0,
        }
    }

    pub fn slot(&self, number: u16) -> Slot {
        self.slots
            .get(usize::from(number))
            .copied()
            .unwrap_or_default()
    }
}

const fn length_widths() -> [u32; 28] {
    let mut widths = [0; 28];
    let mut unset: &mut [u32] = &mut widths;
    let mut slot = 0u32;
    while let Some((width, later)) = unset.split_first_mut() {
        *width = (slot / 4).saturating_sub(1);
        slot = slot.saturating_add(1);
        unset = later;
    }
    widths
}

const fn distance_widths() -> [u32; 60] {
    let mut widths = [0; 60];
    let mut unset: &mut [u32] = &mut widths;
    let mut slot = 0u32;
    while let Some((width, later)) = unset.split_first_mut() {
        *width = match slot {
            0..=33 => (slot / 2).saturating_sub(1),
            34..=47 => 16,
            _ => 18,
        };
        slot = slot.saturating_add(1);
        unset = later;
    }
    widths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_slots_cover_the_values_from_0_up_without_a_gap() {
        for (slot, base, extra_bits) in [
            (LENGTH_SLOTS.slot(0), 0, 0),
            (LENGTH_SLOTS.slot(8), 8, 1),
            (LENGTH_SLOTS.slot(27), 224, 5),
            (SHORT_DISTANCE_SLOTS.slot(7), 192, 6),
            (DISTANCE_SLOTS.slot(3), 3, 0),
            (DISTANCE_SLOTS.slot(34), 131_072, 16),
            (DISTANCE_SLOTS.slot(48), 1_048_576, 18),
            (DISTANCE_SLOTS.slot(59), 3_932_160, 18),
        ] {
            assert_eq!(slot, Slot { base, extra_bits });
        }
    }

    #[test]
    fn a_number_past_the_slots_stands_for_0() {
        assert_eq!(LENGTH_SLOTS.slot(28), Slot::default());
    }
}
