use debar_image::{MacroGroup, MacroSubsignature};

use crate::numbers::scanned_number;

const MACRO_MARK: &[u8] = b"$";
const RANGE_OPENS: &[u8] = b"${";
const BETWEEN_THE_DISTANCES: &[u8] = b"-";
const RANGE_CLOSES: &[u8] = b"}";

pub fn is_a_macro(field: &[u8]) -> bool {
    field.starts_with(MACRO_MARK)
}

pub fn read_macro(field: &[u8]) -> Option<MacroSubsignature> {
    let (minimum, rest) = scanned_number(field.strip_prefix(RANGE_OPENS)?)?;
    let (maximum, rest) = scanned_number(rest.strip_prefix(BETWEEN_THE_DISTANCES)?)?;
    let (group, _ignored_by_the_format) = scanned_number(rest.strip_prefix(RANGE_CLOSES)?)?;
    if !field.ends_with(MACRO_MARK) {
        return None;
    }
    Some(MacroSubsignature {
        group: macro_group(group)?,
        minimum: distance_kept(minimum),
        maximum: distance_kept(maximum),
    })
}

pub fn macro_group(number: u32) -> Option<MacroGroup> {
    MacroGroup::numbered(u8::try_from(number).ok()?)
}

fn distance_kept(distance: u32) -> u16 {
    let [first, second, ..] = distance.to_le_bytes();
    u16::from_le_bytes([first, second])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_macro_is_read_as_the_reference_reads_it() {
        for (field, read) in [
            (&b"${3-6}1$"[..], Some((1, 3, 6))),
            (b"${ 3- 6}1$", Some((1, 3, 6))),
            (b"${+3-6}1$", Some((1, 3, 6))),
            (b"${6-3}1$", Some((1, 6, 3))),
            (b"${-1-6}1$", Some((1, 65_535, 6))),
            (b"${3-65542}1$", Some((1, 3, 6))),
            (b"${3-4294967295}1$", Some((1, 3, 65_535))),
            (b"${3-6}01$", Some((1, 3, 6))),
            (b"${3-6}1 $", Some((1, 3, 6))),
            (b"${3-6}1.5$", Some((1, 3, 6))),
            (b"${3-6}1::i$", Some((1, 3, 6))),
            (b"${0-0}31$", Some((31, 0, 0))),
            (b"${3-6}32$", None),
            (b"${3-6}-1$", None),
            (b"${3-6}1", None),
            (b"${3-6}1$z", None),
            (b"${3-6}1$::i", None),
            (b"${3-6}$", None),
            (b"${3-6}x$", None),
            (b"${3}1$", None),
            (b"${3-}1$", None),
            (b"$3-6}1$", None),
            (b"$", None),
        ] {
            assert_eq!(
                read_macro(field),
                read.map(|(group, minimum, maximum)| MacroSubsignature {
                    group: MacroGroup::numbered(group).unwrap(),
                    minimum,
                    maximum,
                }),
                "{}",
                field.escape_ascii()
            );
        }
    }
}
