use crate::little_endian::Fields;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatedTwice<Stated = u32> {
    low_byte_first: Stated,
    high_byte_first: Stated,
}

impl StatedTwice<u32> {
    pub fn at(bytes: &[u8], at: usize) -> Self {
        let fields = Fields::of(bytes);
        Self {
            low_byte_first: fields.u32_at(at),
            high_byte_first: fields.u32_at(at.saturating_add(4)).swap_bytes(),
        }
    }
}

impl StatedTwice<u16> {
    pub fn short_at(bytes: &[u8], at: usize) -> Self {
        let fields = Fields::of(bytes);
        Self {
            low_byte_first: fields.u16_at(at),
            high_byte_first: fields.u16_at(at.saturating_add(2)).swap_bytes(),
        }
    }
}

impl<Stated: Copy + Eq> StatedTwice<Stated> {
    pub fn agrees(self) -> bool {
        self.low_byte_first == self.high_byte_first
    }

    pub fn each(self) -> impl Iterator<Item = Stated> {
        let other = (!self.agrees()).then_some(self.high_byte_first);
        std::iter::once(self.low_byte_first).chain(other)
    }

    pub fn is_said_to_be(self, value: Stated) -> bool {
        self.each().any(|stated| stated == value)
    }

    pub fn together_with<Other>(self, other: StatedTwice<Other>) -> StatedTwice<(Stated, Other)> {
        StatedTwice {
            low_byte_first: (self.low_byte_first, other.low_byte_first),
            high_byte_first: (self.high_byte_first, other.high_byte_first),
        }
    }

    pub fn one_naming_a_contradiction(self, is_contradicted: &mut bool) -> Stated {
        *is_contradicted |= !self.agrees();
        self.low_byte_first
    }

    pub const fn as_the_reference_reads_it(self) -> Stated {
        self.low_byte_first
    }

    pub const fn as_the_reference_does_not_read_it(self) -> Stated {
        self.high_byte_first
    }
}

impl<Stated: Copy + Ord> StatedTwice<Stated> {
    pub fn largest(self) -> Stated {
        self.low_byte_first.max(self.high_byte_first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_values_that_differ_are_both_told_or_named() {
        let stored = StatedTwice::at(&[9, 2, 0, 0, 0, 0, 0, 0, 3], 1);

        let mut is_contradicted = false;
        assert_eq!(stored.each().collect::<Vec<_>>(), [2, 3]);
        assert_eq!(stored.largest(), 3);
        assert_eq!(stored.one_naming_a_contradiction(&mut is_contradicted), 2);
        assert!(is_contradicted);
        assert!(stored.is_said_to_be(2) && stored.is_said_to_be(3) && !stored.is_said_to_be(4));
    }

    #[test]
    fn two_values_that_agree_are_one() {
        let stored = StatedTwice::short_at(&[0, 8, 8, 0], 0);

        let mut is_contradicted = false;
        assert_eq!(stored.each().collect::<Vec<_>>(), [2048]);
        assert_eq!(
            stored.one_naming_a_contradiction(&mut is_contradicted),
            2048
        );
        assert!(!is_contradicted);
    }

    #[test]
    fn two_things_stated_twice_are_told_by_the_same_copies() {
        let of = |low, high| StatedTwice {
            low_byte_first: low,
            high_byte_first: high,
        };

        let both = of(1, 2).together_with(of(5, 5));

        assert_eq!(both.each().collect::<Vec<_>>(), [(1, 5), (2, 5)]);
    }
}
