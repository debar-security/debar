#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Radix {
    Octal,
    Hexadecimal,
}

impl Radix {
    const fn base(self) -> u32 {
        match self {
            Self::Octal => 8,
            Self::Hexadecimal => 16,
        }
    }

    fn digit(self, byte: u8) -> Option<u64> {
        char::from(byte).to_digit(self.base()).map(u64::from)
    }
}

pub fn octal(field: &[u8]) -> Option<u32> {
    scanned(field, Radix::Octal)
}

pub fn hexadecimal(field: &[u8]) -> Option<u32> {
    scanned(field, Radix::Hexadecimal)
}

fn scanned(field: &[u8], radix: Radix) -> Option<u32> {
    let text_length = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    let text = field.get(..text_length)?;
    let blanks = text.iter().take_while(|byte| is_c_space(**byte)).count();
    let mut rest = text.get(blanks..)?;
    let negative = rest.first() == Some(&b'-');
    if matches!(rest.first(), Some(b'-' | b'+')) {
        rest = rest.get(1..)?;
    }
    if radix == Radix::Hexadecimal
        && matches!(rest.get(..2), Some([b'0', b'x' | b'X']))
        && rest.get(2).and_then(|byte| radix.digit(*byte)).is_some()
    {
        rest = rest.get(2..)?;
    }
    let digits = rest
        .iter()
        .map_while(|byte| radix.digit(*byte))
        .collect::<Vec<u64>>();
    if digits.is_empty() {
        return None;
    }
    let value = digits.iter().fold(0u64, |value, digit| {
        value
            .wrapping_mul(u64::from(radix.base()))
            .wrapping_add(*digit)
    });
    let signed = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    Some(u32::try_from(signed & u64::from(u32::MAX)).unwrap_or(0))
}

const fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_are_read_in_the_radix_and_stop_at_the_first_other_byte() {
        assert_eq!(octal(b"00000000050"), Some(40));
        assert_eq!(octal(b"00000000089"), Some(0));
        assert_eq!(hexadecimal(b"0000002G"), Some(2));
        assert_eq!(hexadecimal(b"0000002a"), Some(42));
        assert_eq!(hexadecimal(b"0000002A"), Some(42));
    }

    #[test]
    fn leading_white_space_and_a_sign_are_accepted() {
        assert_eq!(octal(b"        050"), Some(40));
        assert_eq!(octal(b"+0000000050"), Some(40));
        assert_eq!(octal(b"-0000000001"), Some(u32::MAX));
        assert_eq!(hexadecimal(b"      28"), Some(40));
        assert_eq!(hexadecimal(b"-0000001"), Some(u32::MAX));
    }

    #[test]
    fn a_hexadecimal_prefix_is_accepted_and_an_octal_one_is_not() {
        assert_eq!(hexadecimal(b"0x000028"), Some(40));
        assert_eq!(hexadecimal(b"0xg"), Some(0));
        assert_eq!(octal(b"0x1"), Some(0));
    }

    #[test]
    fn a_value_beyond_thirty_two_bits_is_cut_to_them() {
        assert_eq!(octal(b"40000000000"), Some(0));
        assert_eq!(octal(b"77777777777"), Some(u32::MAX));
    }

    #[test]
    fn a_field_without_a_first_digit_cannot_be_read() {
        assert_eq!(octal(b"80000000000"), None);
        assert_eq!(octal(b"abcdef"), None);
        assert_eq!(hexadecimal(b"zzzzzzzz"), None);
        assert_eq!(octal(b"        "), None);
        assert_eq!(octal(b"-"), None);
        assert_eq!(octal(b""), None);
    }

    #[test]
    fn a_zero_byte_ends_the_field() {
        assert_eq!(octal(b"0000\x000000050"), Some(0));
        assert_eq!(octal(b"\x0000050"), None);
    }
}
