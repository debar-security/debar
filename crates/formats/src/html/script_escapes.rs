const DECODED_ZERO: u8 = 0x01;
const UNREADABLE_BYTE: u8 = 0xff;
const UNREADABLE_UNIT: u16 = 0xffff;
const BYTES_OF_A_PERCENT_ESCAPE: usize = 6;

pub const BYTES_OF_A_UNICODE_ESCAPE: usize = 6;

pub fn decode_string_part(part: &[u8], up_to: usize, into: &mut Vec<u8>) -> usize {
    let mut at = 0usize;
    while at < up_to
        && let Some(&byte) = part.get(at)
    {
        at = at.saturating_add(1);
        if byte != b'\\' {
            into.push(nonzero(byte));
            continue;
        }
        let Some(&escaped) = part.get(at) else {
            into.push(b'\\');
            continue;
        };
        let after = part.get(at.saturating_add(1)..).unwrap_or_default();
        match escaped {
            b'x' if after.len() >= 2 => {
                into.push(nonzero(escaped_byte(after)));
                at = at.saturating_add(3);
            }
            b'x' => {
                into.push(b'\\');
                at = at.saturating_add(1).saturating_add(after.len().min(2));
            }
            b'u' if after.len() >= 4 => {
                push_utf8(escaped_unit(after), into);
                at = at.saturating_add(5);
            }
            b'u' => {
                into.push(b'\\');
                at = at.saturating_add(1);
            }
            _ => {
                into.push(nonzero(control_escape(escaped)));
                at = at.saturating_add(1);
            }
        }
    }
    at
}

const fn control_escape(escaped: u8) -> u8 {
    match escaped {
        b'0' => 0,
        b'b' => 0x08,
        b't' => 0x09,
        b'n' => 0x0a,
        b'v' => 0x0b,
        b'f' => 0x0c,
        b'r' => 0x0d,
        other => other,
    }
}

fn escaped_byte(digits: &[u8]) -> u8 {
    let high = digits
        .first()
        .and_then(|&digit| hex_value(digit))
        .unwrap_or(0);
    match digits.get(1).and_then(|&digit| hex_value(digit)) {
        Some(low) => (high << 4) | low,
        None => UNREADABLE_BYTE,
    }
}

fn escaped_unit(digits: &[u8]) -> u16 {
    let nibble = |index: usize| {
        digits
            .get(index)
            .and_then(|&digit| hex_value(digit))
            .map_or(0, u16::from)
    };
    match digits.get(3).and_then(|&digit| hex_value(digit)) {
        Some(low) => (nibble(0) << 12) | (nibble(1) << 8) | (nibble(2) << 4) | u16::from(low),
        None => UNREADABLE_UNIT,
    }
}

pub fn unescaped(text: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut at = 0usize;
    while let Some(&byte) = text.get(at) {
        let rest = text.get(at..).unwrap_or_default();
        if let Some(unit) = percent_unit(rest) {
            push_utf8(unit, &mut decoded);
            at = at.saturating_add(6);
        } else if let Some(value) = percent_byte(rest) {
            decoded.push(nonzero(value));
            at = at.saturating_add(3);
        } else {
            decoded.push(byte);
            at = at.saturating_add(1);
        }
    }
    decoded
}

pub struct Unescaping<I> {
    text: I,
    ahead: Vec<u8>,
    decoded_last_first: Vec<u8>,
}

impl<I> Unescaping<I> {
    pub const fn new(text: I) -> Self {
        Self {
            text,
            ahead: Vec::new(),
            decoded_last_first: Vec::new(),
        }
    }
}

impl<I: Iterator<Item = u8>> Iterator for Unescaping<I> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        if let Some(byte) = self.decoded_last_first.pop() {
            return Some(byte);
        }
        while self.ahead.len() < BYTES_OF_A_PERCENT_ESCAPE
            && let Some(byte) = self.text.next()
        {
            self.ahead.push(byte);
        }
        let first = *self.ahead.first()?;
        let read = if let Some(unit) = percent_unit(&self.ahead) {
            push_utf8(unit, &mut self.decoded_last_first);
            self.decoded_last_first.reverse();
            6
        } else if let Some(value) = percent_byte(&self.ahead) {
            self.decoded_last_first.push(nonzero(value));
            3
        } else {
            self.decoded_last_first.push(first);
            1
        };
        self.ahead.drain(..read);
        self.decoded_last_first.pop()
    }
}

fn percent_unit(rest: &[u8]) -> Option<u16> {
    let digits = rest.strip_prefix(b"%u")?.get(..4)?;
    let mut unit = 0u16;
    for &digit in digits {
        unit = (unit << 4) | u16::from(hex_value(digit)?);
    }
    Some(unit)
}

fn percent_byte(rest: &[u8]) -> Option<u8> {
    let digits = rest.strip_prefix(b"%")?.get(..2)?;
    let high = hex_value(*digits.first()?)?;
    let low = hex_value(*digits.get(1)?)?;
    Some((high << 4) | low)
}

const fn nonzero(byte: u8) -> u8 {
    if byte == 0 { DECODED_ZERO } else { byte }
}

fn push_utf8(unit: u16, into: &mut Vec<u8>) {
    let six_bits = |shift: u16| 0x80 | u8::try_from((unit >> shift) & 0x3f).unwrap_or(0);
    match unit {
        0 => into.push(DECODED_ZERO),
        0x01..=0x7f => into.push(u8::try_from(unit).unwrap_or(0)),
        0x80..=0x7ff => {
            into.push(0xc0 | u8::try_from(unit >> 6).unwrap_or(0));
            into.push(six_bits(0));
        }
        _ => {
            into.push(0xe0 | u8::try_from(unit >> 12).unwrap_or(0));
            into.push(six_bits(6));
            into.push(six_bits(0));
        }
    }
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(part: &[u8]) -> Vec<u8> {
        let mut into = Vec::new();
        decode_string_part(part, part.len(), &mut into);
        into
    }

    #[test]
    fn escapes_decode_and_a_decoded_zero_is_written_as_one() {
        assert_eq!(
            decoded(br"\0|\x41|\x4z|\xz4|\x00|\u00e9|\uzzzz|\q|\\"),
            b"\x01|A|\xff|\x04|\x01|\xc3\xa9|\xef\xbf\xbf|q|\\".to_vec()
        );
    }

    #[test]
    fn a_short_escape_at_the_end_of_a_part_writes_its_backslash() {
        assert_eq!(decoded(br"\x4"), b"\\".to_vec());
        assert_eq!(decoded(br"\x"), b"\\".to_vec());
        assert_eq!(decoded(br"\u12"), b"\\12".to_vec());
        assert_eq!(decoded(br"\"), b"\\".to_vec());
    }

    #[test]
    fn percent_escapes_unescape_and_others_stay() {
        const ESCAPED: &[u8] = b"%41%u0042%4%zz%u00e9%00%u0000%%41%u004";
        const DECODED: &[u8] = b"AB%4%zz\xc3\xa9\x01\x01%A%u004";
        assert_eq!(unescaped(ESCAPED), DECODED);
        let a_byte_at_a_time: Vec<u8> = Unescaping::new(ESCAPED.iter().copied()).collect();
        assert_eq!(a_byte_at_a_time, DECODED);
    }
}
