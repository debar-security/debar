use debar_platform::spill::PAGE_BYTES;

use super::MOST_PARTS_CHARGED_AT_ONCE;
use super::instructions::{
    INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, PARTS_OF_A_UNIT, parts_for_instructions,
};

const BYTES_READ_FOR_A_UNIT: u64 = 1024;
const BYTES_DECODED_FOR_A_UNIT: u64 = 256;
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 256;
const BYTES_CONVERTED_AGAIN_FOR_A_UNIT: u64 = 2;
const BYTES_SEARCHED_FOR_A_UNIT: u64 = 256;
const INSTRUCTIONS_FOR_A_BYTE_HASHED_BY_BLAKE2SP: u64 = 43;
const INSTRUCTIONS_FOR_A_BYTE_READ_AS_COMMENT_TEXT: u64 = 60;
const PARTS_FOR_A_BYTE_READ: u64 = PARTS_OF_A_UNIT / BYTES_READ_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DECODED: u64 = PARTS_OF_A_UNIT / BYTES_DECODED_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DIGESTED: u64 = PARTS_OF_A_UNIT / BYTES_DIGESTED_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_CONVERTED_AGAIN: u64 = PARTS_OF_A_UNIT / BYTES_CONVERTED_AGAIN_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_SEARCHED: u64 = PARTS_OF_A_UNIT / BYTES_SEARCHED_FOR_A_UNIT;
const INSTRUCTIONS_FOR_A_BYTE_PASSED_BETWEEN_PDF_FILTERS: u64 = 16;
const PARTS_FOR_A_BYTE_PASSED_BETWEEN_PDF_FILTERS: u64 =
    INSTRUCTIONS_FOR_A_BYTE_PASSED_BETWEEN_PDF_FILTERS * PARTS_OF_A_UNIT
        / INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS;
const LEAST_PARTS_FOR_A_READ: u64 = PARTS_OF_A_UNIT * 17 / 4;
const PARTS_FOR_A_BYTE_MATCHED_BEYOND_ITS_READ: u64 = PARTS_OF_A_UNIT - PARTS_FOR_A_BYTE_READ;
pub const UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL: u64 = 136;
pub(super) const PARTS_FOR_A_PAGE_OPENED_FROM_THE_SPILL: u64 =
    UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL * PARTS_OF_A_UNIT;
const TOUCH_MODEL_PAGE_SHIFT: u32 = 12;
const TOUCH_MODEL_PAGE_BYTES: u64 = 1 << TOUCH_MODEL_PAGE_SHIFT;
const TOUCH_MODEL_PAGES: u64 = 1_024;
pub const TOUCH_MODEL_BYTES: u64 = TOUCH_MODEL_PAGES * TOUCH_MODEL_PAGE_BYTES;
const _: () = assert!(PAGE_BYTES == 1 << TOUCH_MODEL_PAGE_SHIFT);
const PARTS_FOR_A_PAGE_MISSED: u64 = PARTS_OF_A_UNIT / 2;
const BYTES_MISSED_FOR_A_UNIT: u64 = 2048;
const BYTES_THE_LEAST_SHARE_OF_A_READ_PAYS_FOR: u64 =
    LEAST_PARTS_FOR_A_READ.div_ceil(PARTS_FOR_A_BYTE_READ);
const _: () = assert!(
    parts_for_a_miss_of(BYTES_THE_LEAST_SHARE_OF_A_READ_PAYS_FOR) <= LEAST_PARTS_FOR_A_READ
);
const _: () = assert!(
    PARTS_FOR_A_PAGE_MISSED + TOUCH_MODEL_PAGE_BYTES * PARTS_OF_A_UNIT / BYTES_MISSED_FOR_A_UNIT
        <= TOUCH_MODEL_PAGE_BYTES * PARTS_FOR_A_BYTE_READ
);

const fn parts_for_a_miss_of(bytes: u64) -> u64 {
    let pages_touched = bytes.div_ceil(TOUCH_MODEL_PAGE_BYTES).saturating_add(1);
    pages_touched
        .saturating_mul(PARTS_FOR_A_PAGE_MISSED)
        .saturating_add(
            bytes
                .saturating_mul(PARTS_OF_A_UNIT)
                .div_ceil(BYTES_MISSED_FOR_A_UNIT),
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteWork {
    Read,
    MatchedBeyondItsRead,
    Decoded,
    Digested,
    HashedByBlake2sp,
    ReadAsCommentText,
    ConvertedAgain,
    Searched,
    PassedBetweenPdfFilters,
}

impl ByteWork {
    #[must_use]
    pub const fn most_bytes_charged_at_once(self) -> u64 {
        match MOST_PARTS_CHARGED_AT_ONCE.checked_div(self.parts_for_a_byte()) {
            Some(bytes) => bytes,
            None => MOST_PARTS_CHARGED_AT_ONCE,
        }
    }

    pub(super) fn parts_for_one_charge_of(self, bytes: u64) -> u64 {
        let parts = bytes.saturating_mul(self.parts_for_a_byte());
        match self {
            Self::Read => parts.max(LEAST_PARTS_FOR_A_READ),
            Self::MatchedBeyondItsRead
            | Self::Decoded
            | Self::Digested
            | Self::HashedByBlake2sp
            | Self::ReadAsCommentText
            | Self::ConvertedAgain
            | Self::Searched
            | Self::PassedBetweenPdfFilters => parts,
        }
    }

    const fn parts_for_a_byte(self) -> u64 {
        match self {
            Self::Read => PARTS_FOR_A_BYTE_READ,
            Self::MatchedBeyondItsRead => PARTS_FOR_A_BYTE_MATCHED_BEYOND_ITS_READ,
            Self::Decoded => PARTS_FOR_A_BYTE_DECODED,
            Self::Digested => PARTS_FOR_A_BYTE_DIGESTED,
            Self::HashedByBlake2sp => {
                parts_for_instructions(INSTRUCTIONS_FOR_A_BYTE_HASHED_BY_BLAKE2SP)
            }
            Self::ReadAsCommentText => {
                parts_for_instructions(INSTRUCTIONS_FOR_A_BYTE_READ_AS_COMMENT_TEXT)
            }
            Self::ConvertedAgain => PARTS_FOR_A_BYTE_CONVERTED_AGAIN,
            Self::Searched => PARTS_FOR_A_BYTE_SEARCHED,
            Self::PassedBetweenPdfFilters => PARTS_FOR_A_BYTE_PASSED_BETWEEN_PDF_FILTERS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ByteWork, parts_for_a_miss_of};

    #[test]
    fn a_read_s_charge_covers_every_page_the_touch_model_could_miss_for_it() {
        for bytes in 0..=(4 << 20) {
            let read = ByteWork::Read.parts_for_one_charge_of(bytes);
            let misses = parts_for_a_miss_of(bytes);
            assert!(
                read >= misses,
                "a read of {bytes} bytes is charged {read} parts, below {misses} for its misses"
            );
        }
    }
}
