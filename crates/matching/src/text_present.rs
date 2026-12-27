use debar_image::{Alternative, REQUIRED_PIECE_BYTES, RequiredPiece};
use debar_platform::input::InputError;

use crate::work_meter::{ExpressionWork, WorkMeter};

const BITS_IN_A_WORD: usize = 64;
const BITS_FOR_AN_OBJECT_BYTE: usize = 2;
const LEAST_BITS: usize = 1 << 12;
const MOST_BITS: usize = 1 << 22;
const SPREAD: u32 = 0x9e37_79b1;

pub(crate) const MOST_TEXT_PRESENT_BYTES: usize = MOST_BITS / 8;

pub(crate) struct TextPresent {
    words: Vec<u64>,
    shift: u32,
}

impl TextPresent {
    pub(crate) fn in_object(object: &[u8], work: &WorkMeter) -> Result<Self, InputError> {
        work.charge_expression_within_the_budget(ExpressionWork::TextNoted {
            bytes: object.len(),
        })?;
        let bits = object
            .len()
            .saturating_mul(BITS_FOR_AN_OBJECT_BYTE)
            .clamp(LEAST_BITS, MOST_BITS)
            .next_power_of_two()
            .min(MOST_BITS);
        let mut present = Self {
            words: vec![0; bits.div_ceil(BITS_IN_A_WORD)],
            shift: u32::BITS.saturating_sub(bits.trailing_zeros()),
        };
        let mut piece = 0u32;
        for (at, byte) in object.iter().enumerate() {
            piece = (piece << 8) | u32::from(byte.to_ascii_lowercase());
            if at.saturating_add(1) >= REQUIRED_PIECE_BYTES {
                present.note(piece);
            }
        }
        Ok(present)
    }

    pub(crate) fn units_to_note(object_length: usize) -> u64 {
        ExpressionWork::TextNoted {
            bytes: object_length,
        }
        .units()
    }

    fn place_of(&self, piece: u32) -> (usize, u64) {
        let bit = piece.wrapping_mul(SPREAD) >> self.shift;
        let word = usize::try_from(bit >> 6).unwrap_or(usize::MAX);
        (word, 1 << (bit & 63))
    }

    #[inline]
    fn note(&mut self, piece: u32) {
        let (word, bit) = self.place_of(piece);
        if let Some(word) = self.words.get_mut(word) {
            *word |= bit;
        }
    }

    fn may_hold(&self, piece: RequiredPiece) -> bool {
        let (word, bit) = self.place_of(u32::from_be_bytes(piece));
        self.words.get(word).is_some_and(|word| word & bit != 0)
    }

    pub(crate) fn may_hold_one_of(&self, alternatives: &[Alternative]) -> bool {
        alternatives.is_empty()
            || alternatives
                .iter()
                .any(|pieces| pieces.iter().all(|piece| self.may_hold(*piece)))
    }
}

pub(crate) struct TextLookedFor {
    pub first_ends_at: Option<usize>,
    pub bytes: usize,
}

pub(crate) fn first_piece_of_one_of(alternatives: &[Alternative], object: &[u8]) -> TextLookedFor {
    let pieces: Vec<u32> = alternatives
        .iter()
        .filter_map(|pieces| pieces.first().copied().map(u32::from_be_bytes))
        .collect();
    let mut last_bytes = 0u32;
    for (byte, looked_at) in object.iter().zip(1usize..) {
        last_bytes = (last_bytes << 8) | u32::from(byte.to_ascii_lowercase());
        if pieces.contains(&last_bytes) && looked_at >= REQUIRED_PIECE_BYTES {
            return TextLookedFor {
                first_ends_at: Some(looked_at),
                bytes: looked_at,
            };
        }
    }
    TextLookedFor {
        first_ends_at: None,
        bytes: object.len(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{TextPresent, first_piece_of_one_of};
    use crate::work_meter::WorkMeter;

    #[test]
    fn text_the_object_holds_in_any_case_may_be_held_and_most_other_text_may_not() {
        let present = TextPresent::in_object(b"An Invoice", &WorkMeter::unlimited()).unwrap();

        assert!(present.may_hold_one_of(&[[*b"invo", *b"nvoi", *b"voic", *b"oice"]]));
        assert!(!present.may_hold_one_of(&[[*b"invo", *b"nvoi", *b"voic", *b"oicf"]]));
        assert!(present.may_hold_one_of(&[[*b"absn"; 4], [*b"an i"; 4]]));
        assert!(present.may_hold_one_of(&[]));
    }

    #[test]
    fn an_object_shorter_than_a_piece_holds_none() {
        let present = TextPresent::in_object(b"inv", &WorkMeter::unlimited()).unwrap();

        assert!(!present.may_hold_one_of(&[[*b"\0inv"; 4]]));
    }

    #[test]
    fn the_first_piece_of_any_alternative_is_found_in_any_case_and_no_part_of_one_is() {
        let ends_at = |object: &[u8]| {
            first_piece_of_one_of(&[[*b"eval"; 4], [*b"\0abc"; 4]], object).first_ends_at
        };

        assert_eq!(ends_at(b"(EvAl eval"), Some(5));
        assert_eq!(ends_at(b"eva l eval"), Some(10));
        assert_eq!(ends_at(b"abc"), None);
        assert_eq!(ends_at(b"\0abc"), Some(4));
    }
}
