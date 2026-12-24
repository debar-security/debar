use debar_platform::input::{InputError, ObjectBytes as _};

use crate::hfs_plus::fork_in_place::ForkInPlace;
use crate::hfs_plus::set_aside::{BYTES_READ_AT_ONCE, UNITS_FOR_A_PIECE, is_of_one_value};
use crate::module::ObjectWindow;

const FEWEST_BYTES_OF_PADDING: u64 = 16;

pub fn next_behind_padding(
    fork: &ForkInPlace<'_>,
    left: &mut ObjectWindow,
) -> Result<Option<ObjectWindow>, InputError> {
    let mut piece = vec![0u8; BYTES_READ_AT_ONCE];
    let end = left.end();
    let mut at = left.offset;
    let mut padding = None;
    let mut starts_at = None;
    while at < end {
        let length = usize::try_from(end.saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(BYTES_READ_AT_ONCE);
        let piece = piece.get_mut(..length).unwrap_or_default();
        fork.charge(UNITS_FOR_A_PIECE)?;
        fork.read_at(at, piece)?;
        if starts_at.is_some() {
            if is_of_one_value(piece) {
                break;
            }
        } else {
            let value = *padding.get_or_insert(piece.first().copied().unwrap_or(0));
            fork.charge(UNITS_FOR_A_PIECE)?;
            let differs = if piece.first() == Some(&value) && is_of_one_value(piece) {
                None
            } else {
                piece.iter().position(|byte| *byte != value)
            };
            starts_at = differs.map(|differs| {
                let found = at.saturating_add(u64::try_from(differs).unwrap_or(u64::MAX));
                if value != 0 || found.saturating_sub(left.offset) < FEWEST_BYTES_OF_PADDING {
                    left.offset
                } else {
                    found
                }
            });
        }
        at = at.saturating_add(piece.length());
    }
    *left = ObjectWindow {
        offset: at,
        length: end.saturating_sub(at),
    };
    Ok(starts_at.map(|starts_at| ObjectWindow {
        offset: starts_at,
        length: at.saturating_sub(starts_at),
    }))
}
