use acceptance::lzx_compression::{FRAME_BYTES, LzxCodes};

use crate::choice_by_number::choice_of;

const LENGTHS_OF_A_MATCH: [usize; 16] =
    [2, 3, 4, 5, 6, 7, 8, 9, 10, 16, 32, 64, 128, 200, 256, 257];
const LENGTHS_OF_A_STORED_BLOCK: [usize; 16] = [
    0,
    1,
    2,
    3,
    4,
    7,
    8,
    15,
    16,
    64,
    255,
    1024,
    4095,
    4096,
    16_384,
    FRAME_BYTES,
];
const CODES: [LzxCodes; 3] = [
    LzxCodes::ByHowOftenTheyAreUsed,
    LzxCodes::AsLongAsTheyCanBe,
    LzxCodes::AsLongAsTheyCanBeForLengthsToo,
];
const WAYS_TO_FAIL: [Failing; 4] = [
    Failing::AtABlockOfNoKind,
    Failing::WithinItsCodes,
    Failing::InAStoredBlockTheInputEndsIn,
    Failing::AtTheEndOfTheInterval,
];
const LEAST_TRANSLATED_BITS: u32 = 12;
const OFFSETS_KEPT: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    BytesWithoutAPattern { count: usize },
    BytesAlike { count: usize },
    Digits { count: usize },
    Calls { count: usize },
    MatchAnywhere { length: usize },
    MatchNearby { length: usize },
    MatchAsFarBackAsCanBe { length: usize },
    MatchAtAnOffsetUsedBefore { length: usize, which: usize },
    MatchOfAnyLength { offsets_shared_by: usize },
    NewBlock { aligned: bool, codes: LzxCodes },
    StoredBlock { length: usize },
    CodedBlockOfNothing { aligned: bool },
    TheStepBefore { times: usize },
    CallsAreTranslated { up_to: u32 },
    Fail(Failing),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failing {
    AtABlockOfNoKind,
    WithinItsCodes,
    InAStoredBlockTheInputEndsIn,
    AtTheEndOfTheInterval,
}

impl Step {
    #[must_use]
    pub fn from_byte(byte: u8) -> Self {
        let amount = usize::from(byte >> 4);
        let doubled = 1usize << amount;
        let length = LENGTHS_OF_A_MATCH.get(amount).copied().unwrap_or(2);
        match byte & 0x0f {
            0 => Self::BytesWithoutAPattern { count: doubled },
            1 => Self::BytesAlike { count: doubled },
            2 => Self::Digits { count: doubled },
            3 => Self::Calls { count: doubled },
            4 | 5 => Self::MatchAnywhere { length },
            6 => Self::MatchNearby { length },
            7 => Self::MatchAsFarBackAsCanBe { length },
            8 => Self::MatchAtAnOffsetUsedBefore {
                length,
                which: amount % OFFSETS_KEPT,
            },
            9 => Self::MatchOfAnyLength {
                offsets_shared_by: doubled,
            },
            10 => Self::NewBlock {
                aligned: amount & 1 == 1,
                codes: choice_of(&CODES, amount >> 1, LzxCodes::ByHowOftenTheyAreUsed),
            },
            11 => Self::StoredBlock {
                length: choice_of(&LENGTHS_OF_A_STORED_BLOCK, amount, 0),
            },
            12 => Self::CodedBlockOfNothing {
                aligned: amount & 1 == 1,
            },
            13 => Self::TheStepBefore { times: doubled },
            14 => Self::CallsAreTranslated {
                up_to: 1 << (LEAST_TRANSLATED_BITS + u32::from(byte >> 4)),
            },
            _ => Self::Fail(choice_of(&WAYS_TO_FAIL, amount, Failing::AtABlockOfNoKind)),
        }
    }
}
