use crate::little_endian::Fields;
use crate::udf::descriptor_tags::{ATTRIBUTES_HEADER, Tag};

const HEADER_BYTES: usize = 24;
const LENGTH_AT: usize = 8;
const SHORTEST_ATTRIBUTE: usize = 12;
const LONGEST_ATTRIBUTE_READ: usize = 64;

pub fn hold_nothing_but_short_ones(attributes: &[u8]) -> bool {
    if !Tag::of(attributes).is(ATTRIBUTES_HEADER) {
        return attributes.iter().all(|byte| *byte == 0);
    }
    let mut left = attributes.get(HEADER_BYTES..).unwrap_or_default();
    while left.iter().any(|byte| *byte != 0) {
        let length = usize::try_from(Fields::of(left).u32_at(LENGTH_AT)).unwrap_or(usize::MAX);
        let (Some(attribute), Some(rest)) = (left.get(..length), left.get(length..)) else {
            return false;
        };
        let holds_more = attribute
            .iter()
            .skip(LONGEST_ATTRIBUTE_READ)
            .any(|byte| *byte != 0);
        if length < SHORTEST_ATTRIBUTE || holds_more {
            return false;
        }
        left = rest;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attributes(lengths: &[(u32, u8)]) -> Vec<u8> {
        let mut area = vec![0u8; HEADER_BYTES];
        area.splice(..2, ATTRIBUTES_HEADER.to_le_bytes());
        area.splice(2..3, [2]);
        let sum = area.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        area.splice(4..5, [sum]);
        for (length, filled_with) in lengths {
            let bytes = usize::try_from(*length).unwrap_or(0);
            let mut attribute = vec![*filled_with; bytes.max(SHORTEST_ATTRIBUTE)];
            attribute.splice(LENGTH_AT..SHORTEST_ATTRIBUTE, length.to_le_bytes());
            area.extend(attribute);
        }
        area
    }

    #[test]
    fn attributes_that_are_all_short_hold_nothing_else() {
        assert!(hold_nothing_but_short_ones(&attributes(&[])));
        assert!(hold_nothing_but_short_ones(&attributes(&[
            (56, 1),
            (64, 2)
        ])));
        assert!(hold_nothing_but_short_ones(&attributes(&[
            (56, 1),
            (400, 0)
        ])));
        assert!(hold_nothing_but_short_ones(&[0; 40]));
    }

    #[test]
    fn a_long_attribute_or_one_that_does_not_end_there_may_hold_more() {
        assert!(!hold_nothing_but_short_ones(&attributes(&[
            (56, 1),
            (65, 2)
        ])));
        assert!(!hold_nothing_but_short_ones(&[1; 40]));
        let mut cut_short = attributes(&[(56, 1)]);
        cut_short.pop();
        assert!(!hold_nothing_but_short_ones(&cut_short));
        assert!(!hold_nothing_but_short_ones(
            &attributes(&[(56, 1), (0, 0)])[..79]
        ));
    }
}
