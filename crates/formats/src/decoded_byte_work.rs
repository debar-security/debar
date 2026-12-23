use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const INFLATED_BYTES_FOR_A_UNIT: u64 = 8;
const BYTES_OF_BZIP2_BLOCKS_FOR_A_UNIT: u64 = 2;
const UNITS_FOR_A_BYTE_OUT_OF_LZMA: u64 = 5;
const UNITS_FOR_A_BYTE_INTO_LZMA: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedBy {
    Inflating,
    WritingBzip2Blocks,
    Lzma,
}

impl DecodedBy {
    pub fn charge(self, packed: &Object<'_>, produced: &[u8]) -> Result<(), InputError> {
        let bytes = produced.length();
        packed.work().charge_within_the_budget(match self {
            Self::Inflating => bytes.div_ceil(INFLATED_BYTES_FOR_A_UNIT),
            Self::WritingBzip2Blocks => bytes.div_ceil(BYTES_OF_BZIP2_BLOCKS_FOR_A_UNIT),
            Self::Lzma => bytes.saturating_mul(UNITS_FOR_A_BYTE_OUT_OF_LZMA),
        })
    }
}

pub fn charge_bytes_into_lzma(packed: &Object<'_>, bytes: &[u8]) -> Result<(), InputError> {
    packed
        .work()
        .charge_within_the_budget(bytes.length().saturating_mul(UNITS_FOR_A_BYTE_INTO_LZMA))
}
