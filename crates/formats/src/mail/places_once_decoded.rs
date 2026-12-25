use memchr::memchr;

use debar_platform::input::{InputError, ObjectBytes};

use crate::mail::line_decoding::hex_digit;
use crate::object::Object;

const PIECE: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BytesBefore {
    pub as_it_is: u64,
    pub once_decoded: u64,
}

impl BytesBefore {
    #[must_use]
    pub const fn after(self, start: Self) -> Self {
        Self {
            as_it_is: self.as_it_is.saturating_sub(start.as_it_is),
            once_decoded: self.once_decoded.saturating_sub(start.once_decoded),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Escape {
    #[default]
    NotBegun,
    Begun,
    WithOneDigit(u8),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PlacesOnceDecoded {
    at: u64,
    escape: Escape,
    before: BytesBefore,
}

impl PlacesOnceDecoded {
    pub fn bytes_before(
        &mut self,
        place: u64,
        object: &Object<'_>,
    ) -> Result<BytesBefore, InputError> {
        if place < self.at {
            *self = Self::default();
        }
        let from = self.at;
        in_pieces(object, from, place, |piece| {
            self.passes_over(piece);
            true
        })?;
        self.at = place;
        Ok(self.before)
    }

    fn passes_over(&mut self, piece: &[u8]) {
        let mut rest = piece;
        while !rest.is_empty() {
            let plain = if self.escape == Escape::NotBegun {
                memchr(b'=', rest).unwrap_or(rest.len())
            } else {
                0
            };
            let (before_an_escape, from_it) = rest.split_at(plain);
            let kept = before_an_escape
                .iter()
                .map(|byte| u64::from(!is_blank(*byte)))
                .fold(0u64, u64::wrapping_add);
            self.before.as_it_is = self.before.as_it_is.saturating_add(kept);
            self.before.once_decoded = self.before.once_decoded.saturating_add(kept);
            rest = from_it;
            if let Some((byte, after)) = rest.split_first() {
                self.passes(*byte);
                rest = after;
            }
        }
    }

    fn passes(&mut self, byte: u8) {
        self.before.as_it_is = self
            .before
            .as_it_is
            .saturating_add(u64::from(!is_blank(byte)));
        let decoded = match (std::mem::take(&mut self.escape), byte) {
            (Escape::NotBegun, b'=') => {
                self.escape = Escape::Begun;
                None
            }
            (Escape::Begun, digit) if digit.is_ascii_hexdigit() => {
                self.escape = Escape::WithOneDigit(digit);
                None
            }
            (Escape::WithOneDigit(high), low) if low.is_ascii_hexdigit() => {
                Some(hex_digit(high).wrapping_shl(4) | hex_digit(low))
            }
            (Escape::NotBegun | Escape::Begun | Escape::WithOneDigit(_), byte) => Some(byte),
        };
        let counts = decoded.is_some_and(|byte| !is_blank(byte));
        self.before.once_decoded = self.before.once_decoded.saturating_add(u64::from(counts));
    }
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, 0 | b' ' | b'\t' | b'\r' | b'\n')
}

pub fn without_blanks_at_the_end(
    object: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<u64, InputError> {
    const MOST_LOOKED_AT: u64 = 64;
    let to = to.min(object.length());
    let start = from.max(to.saturating_sub(MOST_LOOKED_AT)).min(to);
    let mut end = start;
    let mut at = start;
    in_pieces(object, start, to, |piece| {
        for byte in piece {
            at = at.saturating_add(1);
            if !is_blank(*byte) {
                end = at;
            }
        }
        true
    })?;
    Ok(end)
}

fn in_pieces(
    object: &Object<'_>,
    from: u64,
    to: u64,
    mut takes: impl FnMut(&[u8]) -> bool,
) -> Result<(), InputError> {
    let mut buffer = [0u8; PIECE];
    let mut at = from;
    let end = to.min(object.length());
    while at < end {
        let wanted = usize::try_from(end.saturating_sub(at)).map_or(PIECE, |left| left.min(PIECE));
        let piece = buffer.get_mut(..wanted).unwrap_or_default();
        object.read_at(at, piece)?;
        if !takes(piece) {
            return Ok(());
        }
        at = at.saturating_add(ObjectBytes::length(&*piece));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum In {
    TheData,
    ThePadding,
    ADelimiter,
    Headers { of_base64: bool },
    WhatFollowsTheParts,
}

struct Base64Lines {
    within: In,
    line: Vec<u8>,
    is_the_same_once_decoded: bool,
}

const LONGEST_LINE_LOOKED_AT: usize = 1024;

pub fn base64_is_the_same_once_decoded(
    object: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<bool, InputError> {
    let mut lines = Base64Lines {
        within: In::TheData,
        line: Vec::new(),
        is_the_same_once_decoded: true,
    };
    in_pieces(object, from, to, |piece| {
        for byte in piece {
            if *byte == b'\n' {
                lines.ends_a_line();
            } else if lines.line.len() < LONGEST_LINE_LOOKED_AT {
                lines.line.push(*byte);
            } else {
                lines.is_the_same_once_decoded = false;
            }
        }
        lines.is_the_same_once_decoded
    })?;
    lines.ends_a_line();
    Ok(lines.is_the_same_once_decoded)
}

impl Base64Lines {
    fn ends_a_line(&mut self) {
        let line = std::mem::take(&mut self.line);
        let text = line.trim_ascii_end();
        let next = match self.within {
            In::TheData | In::ThePadding | In::WhatFollowsTheParts if text.starts_with(b"--") => {
                Some(if text.ends_with(b"--") {
                    In::WhatFollowsTheParts
                } else {
                    In::ADelimiter
                })
            }
            In::TheData | In::ThePadding => self.after_data(text),
            In::WhatFollowsTheParts => text.is_empty().then_some(In::WhatFollowsTheParts),
            In::ADelimiter => Some(In::Headers {
                of_base64: states_base64(text),
            }),
            In::Headers { of_base64 } if text.is_empty() => of_base64.then_some(In::TheData),
            In::Headers { of_base64 } => Some(In::Headers {
                of_base64: of_base64 || states_base64(text),
            }),
        };
        match next {
            Some(next) => self.within = next,
            None => self.is_the_same_once_decoded = false,
        }
    }

    fn after_data(&self, text: &[u8]) -> Option<In> {
        let mut within = self.within;
        let mut after_an_escaped_blank = false;
        let mut rest = text;
        while let Some((&byte, after)) = rest.split_first() {
            rest = after;
            if byte != b'=' {
                if within == In::ThePadding || after_an_escaped_blank {
                    return None;
                }
                continue;
            }
            let Some((&[high, low], after)) = after.split_first_chunk::<2>() else {
                return after.is_empty().then_some(within);
            };
            rest = after;
            if !(high.is_ascii_hexdigit() && low.is_ascii_hexdigit()) {
                return None;
            }
            match hex_digit(high).wrapping_shl(4) | hex_digit(low) {
                b'=' => within = In::ThePadding,
                blank if is_blank(blank) => after_an_escaped_blank = true,
                _ => return None,
            }
        }
        Some(within)
    }
}

fn states_base64(header: &[u8]) -> bool {
    const STATED: &[u8] = b"content-transfer-encoding:";
    header
        .split_at_checked(STATED.len())
        .is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case(STATED) && value.trim_ascii().eq_ignore_ascii_case(b"base64")
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    fn object(text: &'static str) -> Object<'static> {
        Object::held(text.as_bytes().to_vec(), WorkMeter::unlimited())
    }

    #[test]
    fn a_place_is_counted_in_the_bytes_that_are_no_blanks_before_it() {
        const TEXT: &str = "ab =3D c=\r\nd=20\r\n=C3=A9 z=Zq";
        let text = object(TEXT);
        let mut places = PlacesOnceDecoded::default();
        for (place, as_it_is, once_decoded) in [
            (0, 0, 0),
            (3, 2, 2),
            (11, 7, 4),
            (17, 11, 5),
            (24, 17, 7),
            (3, 2, 2),
        ] {
            let before = places.bytes_before(place, &text).unwrap();
            assert_eq!(
                before,
                BytesBefore {
                    as_it_is,
                    once_decoded
                },
                "{place}"
            );
        }
    }

    #[test]
    fn base64_is_the_same_once_decoded_when_only_its_padding_and_blanks_are_escaped() {
        for (text, is_the_same) in [
            ("QUJD\r\nREVG\r\n", true),
            ("QUJDRA=3D=3D\r\n\r\n", true),
            ("QUJDRA=3D=\r\n=3D\r\n", true),
            ("QUJD=0D=0A=\nREVG=20\n", true),
            ("QUJ=\nD\n", true),
            ("QUJDRA==\n", true),
            ("QUJD=3DREVG\n", false),
            ("QUJDRA=3D=3D\nREVG\n", false),
            ("QUJD=20REVG\n", false),
            ("QUJD=0AREVG\n", false),
            ("QUJD=BBREVG\n", false),
            ("QUJD=42REVG\n", false),
            (
                "QUJDRA=3D=3D\n--b\nContent-Transfer-Encoding: base64\nX: =42\n\nREVG\n--b--\n\n",
                true,
            ),
            (
                "QUJDRA=3D=3D\n--b\nContent-Transfer-Encoding: base64\n\nREVG=42\n",
                false,
            ),
            ("QUJDRA=3D=3D\n--b\nX: y\n\nREVG\n", false),
            ("QUJDRA=3D=3D\n--b--\nREVG\n", false),
        ] {
            let length = u64::try_from(text.len()).unwrap();
            let found = base64_is_the_same_once_decoded(&object(text), 0, length).unwrap();
            assert_eq!(found, is_the_same, "{text}");
        }
    }
}
