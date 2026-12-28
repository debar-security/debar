use debar_image::words_of_places_told_apart;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PlacesCounted {
    highest: Option<u64>,
    words: Vec<u64>,
}

impl PlacesCounted {
    pub(crate) fn counts_anew(&mut self, place: u64, longest: u32) -> bool {
        if self.words.is_empty() {
            self.words = vec![0; words_of_places_told_apart(longest)];
        }
        match self.highest {
            None => self.highest = Some(place),
            Some(highest) if place > highest => {
                self.forget_what_leaves_the_window(highest, place);
                self.highest = Some(place);
            }
            Some(highest) => {
                if highest.saturating_sub(place) >= self.places_told_apart() {
                    return false;
                }
            }
        }
        let bit = bit_of(place);
        let Some(word) = self.word_of(place) else {
            return false;
        };
        let anew = *word & bit == 0;
        *word |= bit;
        anew
    }

    pub(crate) const fn held_bytes(&self) -> usize {
        self.words
            .capacity()
            .saturating_mul(std::mem::size_of::<u64>())
    }

    fn forget_what_leaves_the_window(&mut self, highest: u64, place: u64) {
        if place.saturating_sub(highest) >= self.places_told_apart() {
            self.words.fill(0);
            return;
        }
        let mut next = highest.saturating_add(1);
        while next <= place {
            let last_of_its_word = next | u64::from(u64::BITS.saturating_sub(1));
            let through = last_of_its_word.min(place);
            let cleared = bits_from(next) & bits_through(through);
            if let Some(word) = self.word_of(next) {
                *word &= !cleared;
            }
            let Some(after) = through.checked_add(1) else {
                break;
            };
            next = after;
        }
    }

    fn places_told_apart(&self) -> u64 {
        u64::try_from(self.words.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::from(u64::BITS))
    }

    fn word_of(&mut self, place: u64) -> Option<&mut u64> {
        let words = u64::try_from(self.words.len()).ok()?;
        let at = place
            .checked_div(u64::from(u64::BITS))?
            .checked_rem(words)?;
        self.words.get_mut(usize::try_from(at).ok()?)
    }
}

fn bit_within_its_word(place: u64) -> u32 {
    u32::try_from(place & u64::from(u64::BITS.saturating_sub(1))).unwrap_or(0)
}

fn bit_of(place: u64) -> u64 {
    1u64.wrapping_shl(bit_within_its_word(place))
}

fn bits_from(place: u64) -> u64 {
    u64::MAX.wrapping_shl(bit_within_its_word(place))
}

fn bits_through(place: u64) -> u64 {
    u64::MAX.wrapping_shr(
        u64::BITS
            .saturating_sub(1)
            .saturating_sub(bit_within_its_word(place)),
    )
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn each_place_counts_once_in_whatever_order_places_within_reach_come() {
        for longest in [1, 62, 63, 64, 65, 200] {
            let mut places = PlacesCounted::default();
            let mut counted = BTreeSet::new();
            let mut state = u64::from(longest);
            let mut start = 0;
            for _ in 0..5_000 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let drawn = state >> 33;
                start += [0, 0, 1, 1, 7, 64, 900, 3][usize::try_from(drawn % 8).unwrap()];
                let place = start + (drawn >> 3) % (u64::from(longest) + 1);
                assert_eq!(
                    places.counts_anew(place, longest),
                    counted.insert(place),
                    "{place} within {longest}"
                );
            }
            assert_eq!(
                places.held_bytes(),
                words_of_places_told_apart(longest) * size_of::<u64>()
            );
        }
    }
}
