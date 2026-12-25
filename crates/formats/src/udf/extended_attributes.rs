use std::ops::Range;

use crate::little_endian::Fields;
use crate::udf::descriptor_tags::{ATTRIBUTES_HEADER, Tag};

const HEADER_BYTES: usize = 24;
const LENGTH_AT: usize = 8;
const SHORTEST_ATTRIBUTE: usize = 12;
const KIND_OF_FILE_TIMES: u32 = 5;
const LENGTH_OF_THE_TIMES_AT: usize = 12;
const TIMES_AT: usize = 20;
const TIME_BYTES: usize = 12;
const KIND_FOR_A_WRITERS_USE: u32 = 2048;
const NAME_AT: usize = 17;
const FIXED_BYTES_FOR_A_WRITERS_USE: usize = 48;
const NAMES_OF_THE_STANDARD: [&[u8]; 3] = [
    b"*UDF FreeEASpace\0",
    b"*UDF FreeAppEASpace\0",
    b"*UDF DVD CGMS Info\0",
];

pub fn used_among(attributes: &[u8]) -> Vec<Range<usize>> {
    if !Tag::of(attributes).is(ATTRIBUTES_HEADER) {
        return Vec::new();
    }
    let header = 0..HEADER_BYTES;
    let mut used = vec![header];
    let mut at = HEADER_BYTES;
    while let Some(attribute) = attributes.get(at..).filter(|left| !left.is_empty()) {
        let length = usize::try_from(Fields::of(attribute).u32_at(LENGTH_AT)).unwrap_or(usize::MAX);
        let Some(attribute) = attribute
            .get(..length)
            .filter(|_| length >= SHORTEST_ATTRIBUTE)
        else {
            break;
        };
        let of_a_known_form = bytes_of_a_known_form(attribute);
        if of_a_known_form > 0 {
            used.push(at..at.saturating_add(of_a_known_form));
        }
        at = at.saturating_add(length);
    }
    used
}

fn bytes_of_a_known_form(attribute: &[u8]) -> usize {
    let fields = Fields::of(attribute);
    match fields.u32_at(0) {
        KIND_OF_FILE_TIMES => {
            let length =
                usize::try_from(fields.u32_at(LENGTH_OF_THE_TIMES_AT)).unwrap_or(usize::MAX);
            let end = TIMES_AT.saturating_add(length);
            let are_times = attribute
                .get(TIMES_AT..end)
                .is_some_and(|times| times.chunks(TIME_BYTES).all(is_a_time));
            if are_times { end } else { 0 }
        }
        KIND_FOR_A_WRITERS_USE => {
            let name = attribute.get(NAME_AT..).unwrap_or_default();
            if NAMES_OF_THE_STANDARD
                .iter()
                .any(|known| name.starts_with(known))
            {
                FIXED_BYTES_FOR_A_WRITERS_USE.min(attribute.len())
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn is_a_time(time: &[u8]) -> bool {
    let [
        _,
        _,
        _,
        _,
        month,
        day,
        hour,
        minute,
        second,
        hundredths @ ..,
    ] = time
    else {
        return false;
    };
    hundredths.len() == 3
        && (1..=12).contains(month)
        && (1..=31).contains(day)
        && *hour < 24
        && *minute < 60
        && *second < 60
        && hundredths.iter().all(|part| *part < 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attributes(each: &[Vec<u8>]) -> Vec<u8> {
        let mut area = vec![0u8; HEADER_BYTES];
        area.splice(..2, ATTRIBUTES_HEADER.to_le_bytes());
        area.splice(2..3, [2]);
        let sum = area.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        area.splice(4..5, [sum]);
        area.extend(each.concat());
        area
    }

    fn attribute(kind: u32, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(SHORTEST_ATTRIBUTE.saturating_add(body.len())).unwrap_or(0);
        [
            &kind.to_le_bytes()[..],
            &[1, 0, 0, 0],
            &length.to_le_bytes(),
            body,
        ]
        .concat()
    }

    fn time_of_a_file() -> Vec<u8> {
        let time = [0, 16, 0xe6, 7, 12, 25, 1, 2, 3, 4, 5, 6];
        [&[12, 0, 0, 0, 1, 0, 0, 0][..], &time].concat()
    }

    fn named(name: &[u8]) -> Vec<u8> {
        let mut body = vec![4, 0, 0, 0, 0];
        body.extend(name);
        body.resize(40, 0);
        body
    }

    #[test]
    fn only_attributes_of_a_known_form_are_used() {
        let area = attributes(&[
            attribute(5, &time_of_a_file()),
            attribute(2048, &named(b"*UDF FreeEASpace")),
            attribute(2048, &named(b"*Another Writer")),
        ]);

        assert_eq!(used_among(&area), [0..24, 24..56, 56..104]);
    }

    #[test]
    fn times_that_are_none_are_not_used() {
        let mut no_time = time_of_a_file();
        no_time.splice(12..13, *b"<");
        let area = attributes(&[attribute(5, &no_time)]);

        assert_eq!(used_among(&area), vec![0..24]);
    }

    #[test]
    fn attributes_that_do_not_fill_their_area_or_have_no_header_are_not_used() {
        let mut too_long = attribute(5, &time_of_a_file());
        too_long.splice(LENGTH_AT..SHORTEST_ATTRIBUTE, 400u32.to_le_bytes());

        assert_eq!(used_among(&attributes(&[too_long])), vec![0..24]);
        assert_eq!(used_among(&[1; 100]).len(), 0);
        assert_eq!(used_among(&[]).len(), 0);
    }
}
