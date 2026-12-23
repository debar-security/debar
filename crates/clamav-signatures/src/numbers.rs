use crate::FUNCTIONALITY_LEVEL;

const DECIMAL_BASE: i64 = 10;

#[must_use]
pub fn leading_integer(text: &[u8]) -> i64 {
    let text = skip_c_space(text);
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    let magnitude =
        digits
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .fold(0i64, |value, digit| {
                value
                    .saturating_mul(DECIMAL_BASE)
                    .saturating_add(i64::from(digit.saturating_sub(b'0')))
            });
    if negative {
        magnitude.saturating_neg()
    } else {
        magnitude
    }
}

#[must_use]
pub fn whole_unsigned_decimal(text: &[u8]) -> Option<u64> {
    let text = skip_c_space(text);
    let digits = text.strip_prefix(b"+").unwrap_or(text);
    if digits.is_empty() {
        return Some(0);
    }
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    digits.iter().try_fold(0u64, |value, digit| {
        value
            .checked_mul(10)?
            .checked_add(u64::from(digit.checked_sub(b'0')?))
    })
}

fn skip_c_space(text: &[u8]) -> &[u8] {
    let spaces = text
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r'))
        .count();
    text.get(spaces..).unwrap_or_default()
}

#[must_use]
pub fn outside_the_functionality_level(lowest: Option<u32>, highest: Option<u32>) -> bool {
    let engine = u32::try_from(FUNCTIONALITY_LEVEL).unwrap_or(u32::MAX);
    lowest.is_some_and(|lowest| lowest > engine) || highest.is_some_and(|highest| highest < engine)
}

#[must_use]
pub fn whole_number(field: &[u8]) -> Option<u32> {
    field
        .iter()
        .all(u8::is_ascii_digit)
        .then(|| leading_number(field))
}

#[must_use]
pub fn leading_number(text: &[u8]) -> u32 {
    lowest_32_bits(leading_integer(text))
}

#[must_use]
pub fn scanned_number(text: &[u8]) -> Option<(u32, &[u8])> {
    let (value, rest) = scanned_wide_number(text)?;
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    Some((u32::from_le_bytes([first, second, third, fourth]), rest))
}

#[must_use]
pub fn scanned_wide_number(text: &[u8]) -> Option<(u64, &[u8])> {
    let (negative, unsigned) = sign_of(skip_c_space(text));
    scanned_digits(negative, unsigned, 10)
}

#[must_use]
pub fn scanned_hexadecimal(text: &[u8]) -> Option<u32> {
    let (negative, unsigned) = sign_of(skip_c_space(text));
    let digits = unsigned
        .strip_prefix(b"0x")
        .or_else(|| unsigned.strip_prefix(b"0X"));
    let value = match digits {
        Some(digits) => scanned_digits(negative, digits, 16).map_or(0, |(value, _)| value),
        None => scanned_digits(negative, unsigned, 16)?.0,
    };
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    Some(u32::from_le_bytes([first, second, third, fourth]))
}

fn sign_of(text: &[u8]) -> (bool, &[u8]) {
    match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    }
}

fn scanned_digits(negative: bool, text: &[u8], base: u32) -> Option<(u64, &[u8])> {
    let digits = text
        .iter()
        .take_while(|byte| char::from(**byte).is_digit(base))
        .count();
    let (digits, rest) = text.split_at_checked(digits)?;
    if digits.is_empty() {
        return None;
    }
    let magnitude = digits.iter().try_fold(0u64, |value, digit| {
        value
            .checked_mul(u64::from(base))?
            .checked_add(u64::from(char::from(*digit).to_digit(base)?))
    });
    let value = match magnitude {
        None => u64::MAX,
        Some(magnitude) if negative => magnitude.wrapping_neg(),
        Some(magnitude) => magnitude,
    };
    Some((value, rest))
}

#[must_use]
pub fn scanned_range(text: &[u8]) -> Option<(u32, u32)> {
    let (lowest, rest) = scanned_number(text)?;
    let (highest, _ignored_by_the_format) = scanned_number(rest.strip_prefix(b"-")?)?;
    Some((lowest, highest))
}

fn lowest_32_bits(value: i64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAST_64_BITS: &[u8] = b"99999999999999999999999999";

    #[test]
    fn a_whole_field_is_digits_alone_with_empty_as_zero_and_wraps_to_32_bits() {
        for (field, number) in [
            (&b""[..], Some(0)),
            (b"0", Some(0)),
            (b"007", Some(7)),
            (b"4294967296", Some(0)),
            (b"4294967299", Some(3)),
            (b"2147483648", Some(1 << 31)),
            (b"9223372036854775813", Some(u32::MAX)),
            (PAST_64_BITS, Some(u32::MAX)),
            (b"+7", None),
            (b"-7", None),
            (b" 7", None),
            (b"7 ", None),
            (b"7x", None),
            (b"0x7", None),
        ] {
            assert_eq!(whole_number(field), number, "{field:?}");
        }
    }

    #[test]
    fn a_leading_number_takes_a_sign_and_spaces_and_stops_at_the_first_other_byte() {
        for (text, number) in [
            (&b"7x"[..], 7),
            (b" +7", 7),
            (b"-1", u32::MAX),
            (b"x", 0),
            (b"4294967299", 3),
        ] {
            assert_eq!(leading_number(text), number, "{text:?}");
        }
    }

    #[test]
    fn a_scanned_number_needs_a_digit_and_leaves_what_follows() {
        for (text, scanned) in [
            (&b"7-9"[..], Some((7, &b"-9"[..]))),
            (b" +7", Some((7, b""))),
            (b"-7", Some((u32::MAX - 6, b""))),
            (b"9223372036854775813", Some((5, b""))),
            (b"18446744073709551615", Some((u32::MAX, b""))),
            (b"18446744073709551616", Some((u32::MAX, b""))),
            (PAST_64_BITS, Some((u32::MAX, b""))),
            (b"", None),
            (b"+", None),
            (b"x7", None),
        ] {
            assert_eq!(scanned_number(text), scanned, "{text:?}");
        }
    }

    #[test]
    fn a_scanned_range_is_two_numbers_around_a_hyphen_whatever_follows() {
        for (text, range) in [
            (&b"2-9"[..], Some((2, 9))),
            (b" 2-+9x", Some((2, 9))),
            (b"2--9", Some((2, u32::MAX - 8))),
            (b"2-", None),
            (b"-2", None),
            (b"2 -9", None),
        ] {
            assert_eq!(scanned_range(text), range, "{text:?}");
        }
    }
}
