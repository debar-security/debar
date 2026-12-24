use debar_image::ByteSet;

const BYTES_IN_A_WORD: usize = 8;
const BYTES_IN_A_BLOCK: usize = 32;
const BYTES_PASSED_OVER_FOR_A_UNIT_BY_VALUE: usize = 64;
const BYTES_PASSED_OVER_FOR_A_UNIT_BY_RANGE: usize = 32;
const BYTES_PASSED_OVER_FOR_A_UNIT_BY_SET: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WantedBytes {
    None,
    One(u8),
    Two(u8, u8),
    Three(u8, u8, u8),
    Between { first: u8, others: u8 },
    AnyOf([u64; 4]),
}

impl WantedBytes {
    pub(crate) fn in_the_set(set: &ByteSet) -> Self {
        Self::of(words_of(set))
    }

    pub(crate) fn outside_the_set(set: &ByteSet) -> Self {
        Self::of(words_of(set).map(|word| !word))
    }

    pub(crate) fn in_one_set_or_outside_another(inside: &ByteSet, outside: &ByteSet) -> Self {
        let mut words = words_of(inside);
        for (word, other) in words.iter_mut().zip(words_of(outside)) {
            *word |= !other;
        }
        Self::of(words)
    }

    fn of(words: [u64; 4]) -> Self {
        let count = values_held(words);
        if count > 3 {
            return match (only_first_of_a_range(words), count.checked_sub(1)) {
                (Some(first), Some(others)) => Self::Between {
                    first,
                    others: u8::try_from(others).unwrap_or(u8::MAX),
                },
                _ => Self::AnyOf(words),
            };
        }
        let Some(first) = least_value(words) else {
            return Self::None;
        };
        let others = without(words, first);
        let Some(second) = least_value(others) else {
            return Self::One(first);
        };
        least_value(without(others, second)).map_or(Self::Two(first, second), |third| {
            Self::Three(first, second, third)
        })
    }

    pub(crate) const fn bytes_passed_over_for_a_unit(self) -> usize {
        match self {
            Self::None | Self::One(_) | Self::Two(..) | Self::Three(..) => {
                BYTES_PASSED_OVER_FOR_A_UNIT_BY_VALUE
            }
            Self::Between { .. } => BYTES_PASSED_OVER_FOR_A_UNIT_BY_RANGE,
            Self::AnyOf(_) => BYTES_PASSED_OVER_FOR_A_UNIT_BY_SET,
        }
    }

    pub(crate) fn first_in(self, bytes: &[u8]) -> Option<usize> {
        match self {
            Self::None => None,
            Self::One(one) => memchr::memchr(one, bytes),
            Self::Two(one, two) => memchr::memchr2(one, two, bytes),
            Self::Three(one, two, three) => memchr::memchr3(one, two, three, bytes),
            Self::Between { first, others } => first_between(bytes, first, others),
            Self::AnyOf(words) => bytes.iter().position(|byte| holds(&words, *byte)),
        }
    }

    pub(crate) fn last_in(self, bytes: &[u8]) -> Option<usize> {
        match self {
            Self::None => None,
            Self::One(one) => memchr::memrchr(one, bytes),
            Self::Two(one, two) => memchr::memrchr2(one, two, bytes),
            Self::Three(one, two, three) => memchr::memrchr3(one, two, three, bytes),
            Self::Between { first, others } => last_between(bytes, first, others),
            Self::AnyOf(words) => bytes.iter().rposition(|byte| holds(&words, *byte)),
        }
    }
}

const fn is_between(byte: u8, first: u8, others: u8) -> bool {
    byte.wrapping_sub(first) <= others
}

fn any_between(block: &[u8; BYTES_IN_A_BLOCK], first: u8, others: u8) -> bool {
    let least = block
        .iter()
        .fold(u8::MAX, |least, byte| least.min(byte.wrapping_sub(first)));
    least <= others
}

fn first_between(bytes: &[u8], first: u8, others: u8) -> Option<usize> {
    let (blocks, _) = bytes.as_chunks::<BYTES_IN_A_BLOCK>();
    let passed = blocks
        .iter()
        .position(|block| any_between(block, first, others))
        .unwrap_or(blocks.len())
        .saturating_mul(BYTES_IN_A_BLOCK);
    bytes
        .get(passed..)?
        .iter()
        .position(|byte| is_between(*byte, first, others))
        .map(|found| passed.saturating_add(found))
}

fn last_between(bytes: &[u8], first: u8, others: u8) -> Option<usize> {
    let (before, blocks) = bytes.as_rchunks::<BYTES_IN_A_BLOCK>();
    let kept = blocks
        .iter()
        .rposition(|block| any_between(block, first, others))
        .map_or(0, |block| block.saturating_add(1))
        .saturating_mul(BYTES_IN_A_BLOCK)
        .saturating_add(before.len());
    bytes
        .get(..kept)?
        .iter()
        .rposition(|byte| is_between(*byte, first, others))
}

fn only_first_of_a_range(words: [u64; 4]) -> Option<u8> {
    let [low, second, third, high] = words;
    let starting = |word: u64, before: u64| word & !((word << 1) | (before >> 63));
    let firsts = [
        starting(low, high),
        starting(second, low),
        starting(third, second),
        starting(high, third),
    ];
    (values_held(firsts) == 1)
        .then(|| least_value(firsts))
        .flatten()
}

fn values_held(words: [u64; 4]) -> u32 {
    let [low, second, third, high] = words;
    low.count_ones()
        .saturating_add(second.count_ones())
        .saturating_add(third.count_ones())
        .saturating_add(high.count_ones())
}

fn least_value(words: [u64; 4]) -> Option<u8> {
    let [low, second, third, high] = words;
    let (first_of_the_word, word) = if low != 0 {
        (0u8, low)
    } else if second != 0 {
        (64, second)
    } else if third != 0 {
        (128, third)
    } else if high != 0 {
        (192, high)
    } else {
        return None;
    };
    let place = u8::try_from(word.trailing_zeros()).ok()?;
    first_of_the_word.checked_add(place)
}

fn without(words: [u64; 4], value: u8) -> [u64; 4] {
    let mut words = words;
    if let Some(word) = words.get_mut(usize::from(value >> 6)) {
        *word &= !(1 << (value & 63));
    }
    words
}

fn holds(words: &[u64; 4], byte: u8) -> bool {
    words
        .get(usize::from(byte >> 6))
        .is_some_and(|word| word & (1 << (byte & 63)) != 0)
}

fn words_of(set: &ByteSet) -> [u64; 4] {
    let mut words = [0u64; 4];
    for (word, bytes) in words.iter_mut().zip(set.0.as_chunks::<BYTES_IN_A_WORD>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_of_set_finds_its_first_and_last_byte_in_and_outside_it() {
        let bytes: Vec<u8> = (0..=u8::MAX).chain((0..=u8::MAX).rev()).collect();
        let scattered = [0usize, 1, 2, 3, 4, 100, 252, 253, 254, 255, 256].map(|members| {
            ByteSet::of(
                (0..=u8::MAX)
                    .filter(|byte| usize::from(byte.wrapping_mul(167).wrapping_add(31)) < members),
            )
        });
        let ranges = [0u8, 5, 60, 250]
            .map(|first| ByteSet::of((0..80).map(|other| first.wrapping_add(other))));
        for set in scattered.into_iter().chain(ranges) {
            for (wanted, inside) in [
                (WantedBytes::in_the_set(&set), true),
                (WantedBytes::outside_the_set(&set), false),
            ] {
                let is_wanted = |byte: &u8| set.contains(*byte) == inside;
                assert_eq!(wanted.first_in(&bytes), bytes.iter().position(is_wanted));
                assert_eq!(wanted.last_in(&bytes), bytes.iter().rposition(is_wanted));
            }
        }
    }

    #[test]
    fn a_set_of_one_range_is_told_by_its_first_and_its_other_bytes() {
        for first in [0u8, 1, 60, 63, 64, 120, 128, 190, 250, 255] {
            for others in [3u8, 4, 60, 70, 200, 254] {
                let range = ByteSet::of((0..=others).map(|other| first.wrapping_add(other)));
                assert_eq!(
                    WantedBytes::in_the_set(&range),
                    WantedBytes::Between { first, others }
                );
            }
        }
    }
}
