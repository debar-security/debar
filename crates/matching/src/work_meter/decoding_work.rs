use super::instructions::parts_for_instructions;

const INSTRUCTIONS_FOR_A_BYTE_KEPT: u64 = 4;
const INSTRUCTIONS_FOR_A_BYTE_INFLATED: u64 = 3;
const MOST_INSTRUCTIONS_FOR_THE_SYMBOLS_OF_A_BYTE_INFLATED: u64 = 22;
const MOST_INSTRUCTIONS_FOR_THE_SYMBOLS_IN_A_BYTE_INFLATED_FROM: u64 = 290;
const INSTRUCTIONS_FOR_A_BYTE_DEFLATED_SYMBOLS_MAKE: u64 = 10;
const INSTRUCTIONS_FOR_AN_ADC_PHRASE: u64 = 175;
const INSTRUCTIONS_FOR_A_BYTE_AN_ADC_PHRASE_MAKES: u64 = 8;
const INSTRUCTIONS_FOR_A_BYTE_TAKEN_BY_BZIP2: u64 = 500;
const INSTRUCTIONS_FOR_A_BYTE_SORTED_BACK_BY_BZIP2: u64 = 50;
const INSTRUCTIONS_FOR_A_BYTE_HANDED_OUT_BY_BZIP2: u64 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodingWork {
    Kept { bytes: u64 },
    Inflated { from_bytes: u64, bytes: u64 },
    MadeByDeflateSymbols { bytes: u64 },
    AdcPhrase,
    MadeByAdcPhrases { bytes: u64 },
    TakenByBzip2 { bytes: u64 },
    SortedBackByBzip2 { bytes: u64 },
    HandedOutByBzip2 { bytes: u64 },
}

impl DecodingWork {
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(match self {
            Self::Kept { bytes } => bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_KEPT),
            Self::Inflated { from_bytes, bytes } => {
                let symbols =
                    bytes
                        .saturating_mul(MOST_INSTRUCTIONS_FOR_THE_SYMBOLS_OF_A_BYTE_INFLATED)
                        .min(from_bytes.saturating_mul(
                            MOST_INSTRUCTIONS_FOR_THE_SYMBOLS_IN_A_BYTE_INFLATED_FROM,
                        ));
                bytes
                    .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_INFLATED)
                    .saturating_add(symbols)
            }
            Self::MadeByDeflateSymbols { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_DEFLATED_SYMBOLS_MAKE)
            }
            Self::AdcPhrase => INSTRUCTIONS_FOR_AN_ADC_PHRASE,
            Self::MadeByAdcPhrases { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_AN_ADC_PHRASE_MAKES)
            }
            Self::TakenByBzip2 { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_TAKEN_BY_BZIP2)
            }
            Self::SortedBackByBzip2 { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_SORTED_BACK_BY_BZIP2)
            }
            Self::HandedOutByBzip2 { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_HANDED_OUT_BY_BZIP2)
            }
        })
    }
}
