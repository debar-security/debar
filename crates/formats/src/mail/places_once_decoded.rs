use memchr::memchr;

use debar_platform::input::{InputError, ObjectBytes};

use crate::mail::line_decoding::hex_digit;
use crate::mail::lines::{LineReader, Reading};
use crate::object::Object;

const PIECE: usize = 2 * 1024;
const BYTES_READ_BACK_AT_ONCE: u64 = 64;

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
struct Counted {
    up_to: u64,
    escape: Escape,
    before: BytesBefore,
}

#[derive(Debug, Default)]
pub struct PlacesOnceDecoded {
    last: Counted,
    kept: Vec<Counted>,
    widened: u32,
}

const PLACES_KEPT: usize = 512;

impl PlacesOnceDecoded {
    pub fn bytes_before(
        &mut self,
        place: u64,
        object: &Object<'_>,
    ) -> Result<BytesBefore, InputError> {
        if place < self.last.up_to {
            let not_after = self.kept.partition_point(|kept| kept.up_to <= place);
            self.last = not_after
                .checked_sub(1)
                .and_then(|nearest| self.kept.get(nearest))
                .copied()
                .unwrap_or_default();
        }
        let from = self.last.up_to;
        in_pieces(object, from, place, |piece| {
            self.last.passes_over(piece);
            self.last.up_to = self.last.up_to.saturating_add(ObjectBytes::length(piece));
            self.keep_the_last();
            true
        })?;
        Ok(self.last.before)
    }

    fn keep_the_last(&mut self) {
        let apart = u64::try_from(PIECE)
            .unwrap_or(u64::MAX)
            .checked_shl(self.widened)
            .unwrap_or(u64::MAX);
        let kept_up_to = self.kept.last().map_or(0, |kept| kept.up_to);
        if self.last.up_to < kept_up_to.saturating_add(apart) {
            return;
        }
        if self.kept.len() == PLACES_KEPT {
            let mut is_kept = false;
            self.kept.retain(|_| {
                is_kept = !is_kept;
                !is_kept
            });
            self.widened = self.widened.saturating_add(1);
        }
        self.kept.push(self.last);
    }
}

impl Counted {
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
    let mut end = to.min(object.length());
    while end > from {
        let start = from.max(end.saturating_sub(BYTES_READ_BACK_AT_ONCE));
        let mut without_blanks = None;
        let mut at = start;
        in_pieces(object, start, end, |piece| {
            for byte in piece {
                at = at.saturating_add(1);
                if !is_blank(*byte) {
                    without_blanks = Some(at);
                }
            }
            true
        })?;
        if let Some(without_blanks) = without_blanks {
            return Ok(without_blanks);
        }
        end = start;
    }
    Ok(from.min(to))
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

pub fn base64_is_the_same_once_decoded(
    object: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<bool, InputError> {
    let mut lines = LineReader::new(object, from, to, Reading::Again);
    let mut within = In::TheData;
    while let Some(line) = lines.next_line()? {
        match within.after(line.text.trim_ascii_end()) {
            Some(next) => within = next,
            None => return Ok(false),
        }
    }
    Ok(true)
}

impl In {
    fn after(self, text: &[u8]) -> Option<Self> {
        match self {
            Self::TheData | Self::ThePadding | Self::WhatFollowsTheParts
                if text.starts_with(b"--") =>
            {
                Some(if text.ends_with(b"--") {
                    Self::WhatFollowsTheParts
                } else {
                    Self::ADelimiter
                })
            }
            Self::TheData | Self::ThePadding => self.after_data(text),
            Self::WhatFollowsTheParts => text.is_empty().then_some(self),
            Self::ADelimiter => Some(Self::Headers {
                of_base64: states_base64(text),
            }),
            Self::Headers { of_base64 } if text.is_empty() => of_base64.then_some(Self::TheData),
            Self::Headers { of_base64 } => Some(Self::Headers {
                of_base64: of_base64 || states_base64(text),
            }),
        }
    }

    fn after_data(self, text: &[u8]) -> Option<Self> {
        let mut within = self;
        let mut after_an_escaped_blank = false;
        let mut rest = text;
        while let Some((&byte, after)) = rest.split_first() {
            rest = after;
            if byte != b'=' {
                if within == Self::ThePadding || after_an_escaped_blank {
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
                b'=' => within = Self::ThePadding,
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
            ("QUJDRA==\n", false),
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
