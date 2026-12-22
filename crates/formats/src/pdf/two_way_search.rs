use crate::pdf::searchable::Searchable;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stretch {
    pub at: u64,
    pub length: u64,
}

impl Stretch {
    fn byte<T: Searchable + ?Sized>(self, text: &T, within: u64) -> Option<u8> {
        text.byte(self.at.checked_add(within)?)
    }

    pub fn found_again<T: Searchable + ?Sized>(self, text: &T, from: u64, end: u64) -> Option<u64> {
        let halves = Halves::of(self, text)?;
        let mut start = from;
        let mut known_to_match = 0u64;
        while start.checked_add(self.length)? <= end {
            let candidate = Self {
                at: start,
                length: self.length,
            };
            let mut within = halves.right.max(known_to_match);
            while within < self.length
                && self.byte(text, within)? == candidate.byte(text, within)?
            {
                within = within.checked_add(1)?;
            }
            if within < self.length {
                start = start
                    .checked_add(within.checked_sub(halves.right)?)?
                    .checked_add(1)?;
                known_to_match = 0;
                continue;
            }
            let mut unmatched = halves.right;
            while unmatched > known_to_match {
                let before = unmatched.checked_sub(1)?;
                if self.byte(text, before)? != candidate.byte(text, before)? {
                    break;
                }
                unmatched = before;
            }
            if unmatched <= known_to_match {
                return Some(start);
            }
            start = start.checked_add(halves.shift)?;
            known_to_match = halves.matching_after_the_shift;
        }
        None
    }

    fn greatest_suffix<T: Searchable + ?Sized>(
        self,
        text: &T,
        is_greater: fn(u8, u8) -> bool,
    ) -> Option<Suffix> {
        let mut greatest = Suffix { at: 0, period: 1 };
        let mut challenger = 1u64;
        let mut alike = 0u64;
        while challenger.checked_add(alike)? < self.length {
            let challenging = self.byte(text, challenger.checked_add(alike)?)?;
            let standing = self.byte(text, greatest.at.checked_add(alike)?)?;
            if challenging == standing {
                alike = alike.checked_add(1)?;
                if alike == greatest.period {
                    challenger = challenger.checked_add(alike)?;
                    alike = 0;
                }
            } else if is_greater(challenging, standing) {
                greatest = Suffix {
                    at: challenger,
                    period: 1,
                };
                challenger = challenger.checked_add(1)?;
                alike = 0;
            } else {
                challenger = challenger.checked_add(alike)?.checked_add(1)?;
                alike = 0;
                greatest.period = challenger.checked_sub(greatest.at)?;
            }
        }
        Some(greatest)
    }
}

struct Suffix {
    at: u64,
    period: u64,
}

struct Halves {
    right: u64,
    shift: u64,
    matching_after_the_shift: u64,
}

impl Halves {
    fn of<T: Searchable + ?Sized>(sought: Stretch, text: &T) -> Option<Self> {
        let ascending = sought.greatest_suffix(text, |first, second| first > second)?;
        let descending = sought.greatest_suffix(text, |first, second| first < second)?;
        let Suffix { at: right, period } = if ascending.at > descending.at {
            ascending
        } else {
            descending
        };
        let mut left_repeats = right.checked_add(period)? <= sought.length;
        let mut within = 0u64;
        while left_repeats && within < right {
            left_repeats =
                sought.byte(text, within)? == sought.byte(text, within.checked_add(period)?)?;
            within = within.checked_add(1)?;
        }
        Some(if left_repeats {
            Self {
                right,
                shift: period,
                matching_after_the_shift: sought.length.saturating_sub(period),
            }
        } else {
            Self {
                right,
                shift: right
                    .max(sought.length.checked_sub(right)?)
                    .checked_add(1)?,
                matching_after_the_shift: 0,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::cell::Cell;

    use super::*;

    struct CountedReads<'t> {
        text: &'t [u8],
        reads: Cell<u64>,
    }

    impl Searchable for CountedReads<'_> {
        fn length(&self) -> u64 {
            self.text.length()
        }

        fn byte(&self, at: u64) -> Option<u8> {
            self.reads.set(self.reads.get() + 1);
            self.text.byte(at)
        }

        fn find(&self, _needle: &[u8], _from: u64, _end: u64) -> Option<u64> {
            None
        }

        fn find_byte(&self, _byte: u8, _from: u64, _end: u64) -> Option<u64> {
            None
        }

        fn copy(&self, _from: u64, _length: u64, _into: &mut Vec<u8>) {}

        fn count_an_object_read(&self) {}

        fn count_bytes_examined(&self, _bytes: u64) {}
    }

    fn found(sought: &[u8], searched: &[u8]) -> (Option<u64>, u64) {
        let together = [sought, searched].concat();
        let text = CountedReads {
            text: &together,
            reads: Cell::new(0),
        };
        let from = sought.length();
        let stretch = Stretch {
            at: 0,
            length: from,
        };
        let found = stretch.found_again(&text, from, together.as_slice().length());
        (found.map(|at| at - from), text.reads.get())
    }

    fn every_string(letters: &[u8], longest: u32) -> Vec<Vec<u8>> {
        let base = letters.len();
        (0..=longest)
            .flat_map(|length| {
                (0..base.pow(length)).map(move |mut number| {
                    (0..length)
                        .map(|_| {
                            let letter = letters.get(number % base).copied().unwrap();
                            number /= base;
                            letter
                        })
                        .collect()
                })
            })
            .collect()
    }

    #[test]
    fn the_first_occurrence_is_found_for_every_short_string_and_text() {
        for (letters, longest_sought, longest_searched) in [(&b"ab"[..], 7, 11), (b"abc", 4, 7)] {
            let searched = every_string(letters, longest_searched);
            for sought in every_string(letters, longest_sought) {
                for text in &searched {
                    assert_eq!(
                        found(&sought, text).0,
                        text.as_slice().find(&sought, 0, text.as_slice().length()),
                        "{sought:?} in {text:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_bytes_read_stay_in_proportion_to_what_is_sought_and_searched() {
        let repeated = |unit: &[u8], length: usize| -> Vec<u8> {
            unit.iter().copied().cycle().take(length).collect()
        };
        for length in [1_000usize, 2_000, 4_000] {
            for (sought, searched) in [
                (
                    [&repeated(b"A", length), &b"B"[..]].concat(),
                    repeated(b"A", 3 * length),
                ),
                (
                    [b"B", &repeated(b"A", length)[..]].concat(),
                    repeated(b"A", 3 * length),
                ),
                (
                    [
                        &repeated(b"A", length / 2)[..],
                        b"B",
                        &repeated(b"A", length / 2)[..],
                    ]
                    .concat(),
                    repeated(b"A", 3 * length),
                ),
                (
                    [&repeated(b"AB", length), &b"C"[..]].concat(),
                    repeated(b"AB", 3 * length),
                ),
                (
                    repeated(b"A", length),
                    repeated(
                        &[&repeated(b"A", length - 1), &b"B"[..]].concat(),
                        3 * length,
                    ),
                ),
                (
                    repeated(b"AAB", length),
                    repeated(
                        &[&repeated(b"AAB", length - 1), &b"C"[..]].concat(),
                        3 * length,
                    ),
                ),
            ] {
                let (at, reads) = found(&sought, &searched);
                assert_eq!(at, None);
                let bytes = u64::try_from(sought.len() + searched.len()).unwrap();
                assert!(reads <= 8 * bytes, "{reads} reads for {bytes} bytes");
            }
        }
    }
}
