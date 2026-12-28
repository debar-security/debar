use crate::pdf::objects::{Filter, MOST_FILTERS};

const FILTERS_IN_A_BYTE: usize = 2;
const BITS_OF_A_FILTER: u32 = 4;
const LOWER_FILTER: u8 = 0x0f;
const FILTERS_BY_THEIR_BITS: [Filter; 10] = [
    Filter::AsciiHex,
    Filter::Ascii85,
    Filter::Flate,
    Filter::Lzw,
    Filter::LzwLeftEncoded,
    Filter::RunLength,
    Filter::Fax,
    Filter::Dct,
    Filter::Jpx,
    Filter::Crypt,
];

const fn bits_of(filter: Filter) -> u8 {
    match filter {
        Filter::AsciiHex => 0,
        Filter::Ascii85 => 1,
        Filter::Flate => 2,
        Filter::Lzw => 3,
        Filter::LzwLeftEncoded => 4,
        Filter::RunLength => 5,
        Filter::Fax => 6,
        Filter::Dct => 7,
        Filter::Jpx => 8,
        Filter::Crypt => 9,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamedFilters {
    two_in_each_byte: [u8; MOST_FILTERS / FILTERS_IN_A_BYTE],
    length: u8,
}

impl NamedFilters {
    pub fn len(&self) -> usize {
        usize::from(self.length)
    }

    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub fn add_unless_full(&mut self, filter: Filter) {
        let bits = bits_of(filter);
        let place = self.len();
        if let Some(byte) = self.two_in_each_byte.get_mut(place / FILTERS_IN_A_BYTE) {
            *byte |= if place.is_multiple_of(FILTERS_IN_A_BYTE) {
                bits
            } else {
                bits << BITS_OF_A_FILTER
            };
            self.length = self.length.saturating_add(1);
        }
    }

    pub fn each(&self) -> impl Iterator<Item = Filter> {
        self.two_in_each_byte
            .iter()
            .flat_map(|byte| [byte & LOWER_FILTER, byte >> BITS_OF_A_FILTER])
            .take(self.len())
            .filter_map(|bits| FILTERS_BY_THEIR_BITS.get(usize::from(bits)).copied())
    }

    pub fn in_order(&self) -> Vec<Filter> {
        self.each().collect()
    }

    pub fn contains(&self, filter: Filter) -> bool {
        self.each().any(|named| named == filter)
    }

    pub fn leave_lzw_encoded(&mut self) {
        let mut left_encoded = Self::default();
        for filter in self.each() {
            left_encoded.add_unless_full(match filter {
                Filter::Lzw => Filter::LzwLeftEncoded,
                filter => filter,
            });
        }
        *self = left_encoded;
    }

    #[must_use]
    pub fn without_crypt_filters(&self) -> Self {
        let mut others = Self::default();
        for filter in self.each().filter(|filter| *filter != Filter::Crypt) {
            others.add_unless_full(filter);
        }
        others
    }
}

#[cfg(test)]
mod tests {
    use super::{FILTERS_BY_THEIR_BITS, NamedFilters};
    use crate::pdf::objects::{Filter, MOST_FILTERS};

    #[test]
    fn as_many_filters_as_are_kept_come_back_in_their_order_and_no_more() {
        let named: Vec<Filter> = FILTERS_BY_THEIR_BITS
            .into_iter()
            .cycle()
            .take(MOST_FILTERS + 3)
            .collect();
        let mut filters = NamedFilters::default();
        assert!(filters.is_empty());

        for filter in &named {
            filters.add_unless_full(*filter);
        }

        assert_eq!(filters.in_order(), named[..MOST_FILTERS]);
        assert!(filters.contains(Filter::Crypt));
        filters.leave_lzw_encoded();
        assert!(!filters.contains(Filter::Lzw));
        assert_eq!(filters.len(), MOST_FILTERS);
        let without_crypt_filters = filters.without_crypt_filters();
        assert!(!without_crypt_filters.contains(Filter::Crypt));
        assert!(without_crypt_filters.contains(Filter::Jpx));
    }
}
