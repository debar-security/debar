use super::instructions::{all_of, parts_for_instructions};
use super::unpacking_work::UnpackingSteps;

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
const INSTRUCTIONS_FOR_A_CABINET_FILE: u64 = 4_000;
const INSTRUCTIONS_FOR_AN_MSZIP_FOLDER_OPENED: u64 = 13_000;
const INSTRUCTIONS_FOR_AN_LZX_FOLDER_OPENED: u64 = 22_000;
const INSTRUCTIONS_FOR_LZX_STARTED_AFRESH: u64 = 500;
const BYTES_OF_AN_LZX_WINDOW_FILLED_AGAIN_FOR_ONE_INSTRUCTION: u64 = 2;
const INSTRUCTIONS_FOR_A_HELP_FILE_CHUNK: u64 = 600;
const INSTRUCTIONS_FOR_A_HELP_FILE_ENTRY: u64 = 145;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_HELP_FILE_ENTRY: u64 = 16;
const INSTRUCTIONS_FOR_A_HELP_FILE_STRETCH: u64 = 500;
const INSTRUCTIONS_FOR_A_LOOK_AT_A_HELP_FILE_STRETCH: u64 = 50;
const INSTRUCTIONS_FOR_A_HELP_FILE_STEP: u64 = 2_000;
const INSTRUCTIONS_FOR_A_HELP_FILE_INTERVAL_BEGUN: u64 = 1_000;
const INSTRUCTIONS_FOR_A_HELP_FILE_INTERVAL_LOOKED_UP: u64 = 150;
const INSTRUCTIONS_FOR_A_QUANTUM_FOLDER_OPENED: u64 = 13_000;
const INSTRUCTIONS_FOR_A_KEPT_STRETCH_JOINED: u64 = 600;
const INSTRUCTIONS_FOR_A_KEPT_STRETCH_READ: u64 = 150;
const INSTRUCTIONS_FOR_A_BYTE_MADE: u64 = 1;
const INSTRUCTIONS_FOR_A_COPYING_RUN: u64 = 30;
const INSTRUCTIONS_FOR_A_PREDICTED_AUDIO_BYTE: u64 = 170;
const INSTRUCTIONS_FOR_A_BYTE_SEARCHED_FOR_CALLS: u64 = 6;
const INSTRUCTIONS_FOR_A_CALL_TRANSLATED: u64 = 30;
const INSTRUCTIONS_FOR_A_BYTE_PASSED_TO_A_BRANCH: u64 = 6;
const INSTRUCTIONS_FOR_A_BRANCH_WEIGHED: u64 = 200;
const INSTRUCTIONS_FOR_A_TARGET_JOINED: u64 = 200;
const INSTRUCTIONS_FOR_A_BYTE_WITH_A_FILTER_UNDONE: u64 = 9;
const INSTRUCTIONS_FOR_A_BYTE_CONVERTED_AGAIN: u64 = 3;
const INSTRUCTIONS_FOR_A_STEP_OF_CONVERTING_AGAIN: u64 = 60;
const INSTRUCTIONS_FOR_A_BYTE_CHECKED_BY_CRC_64: u64 = 6;
const INSTRUCTIONS_FOR_A_BYTE_CHECKED_BY_SHA_256: u64 = 40;
const INSTRUCTIONS_FOR_AN_LZW_CODE: u64 = 50;
const INSTRUCTIONS_FOR_A_BYTE_LZW_CODES_MAKE: u64 = 10;
const INSTRUCTIONS_FOR_A_PPMD_SYMBOL: u64 = 100;
const INSTRUCTIONS_FOR_A_PPMD_STEP: u64 = 3;
const INSTRUCTIONS_FOR_A_RAR_FILTER_READ: u64 = 500;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_RAR_FILTER_READ: u64 = 120;
const INSTRUCTIONS_FOR_A_WAITING_RAR_FILTER_WALKED: u64 = 60;
const INSTRUCTIONS_FOR_A_RAR_FILTER_APPLIED: u64 = 1_000;
const INSTRUCTIONS_FOR_A_BYTE_COPIED_TO_A_RAR_FILTER: u64 = 8;
const INSTRUCTIONS_FOR_A_BYTE_OF_RAR_AUDIO_FILTERED: u64 = 90;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_RAR_PICTURE_FILTERED: u64 = 65;
const INSTRUCTIONS_FOR_A_BYTE_OF_ITANIUM_CODE_FILTERED: u64 = 140;
const INSTRUCTIONS_FOR_A_BYTE_OF_CODE_FILTERED: u64 = 25;
const INSTRUCTIONS_FOR_A_DELTA_BYTE_FILTERED: u64 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Mszip,
    Lzx,
    Quantum,
    Rar,
    Lzma,
    MewLzma,
}

struct CodecInstructions {
    byte_taken: u64,
    symbol: u64,
    code_bit_walked: u64,
    copied_match: u64,
}

impl Codec {
    const fn instructions(self) -> CodecInstructions {
        match self {
            Self::Mszip => CodecInstructions {
                byte_taken: 50,
                symbol: 85,
                code_bit_walked: 35,
                copied_match: 230,
            },
            Self::Lzx => CodecInstructions {
                byte_taken: 50,
                symbol: 135,
                code_bit_walked: 10,
                copied_match: 205,
            },
            Self::Quantum => CodecInstructions {
                byte_taken: 0,
                symbol: 400,
                code_bit_walked: 0,
                copied_match: 205,
            },
            Self::Rar => CodecInstructions {
                byte_taken: 18,
                symbol: 130,
                code_bit_walked: 34,
                copied_match: 215,
            },
            Self::Lzma => CodecInstructions {
                byte_taken: 0,
                symbol: 320,
                code_bit_walked: 0,
                copied_match: 130,
            },
            Self::MewLzma => CodecInstructions {
                byte_taken: 0,
                symbol: 200,
                code_bit_walked: 60,
                copied_match: 150,
            },
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    pub bytes_taken: u64,
    pub symbols: u64,
    pub code_bits_walked: u64,
    pub matches: u64,
    pub copying_runs: u64,
    pub bytes_made: u64,
    pub audio_bytes_predicted: u64,
    pub bytes_searched_for_calls: u64,
    pub calls_translated: u64,
}

impl Decoded {
    #[must_use]
    pub const fn and(self, more: Self) -> Self {
        Self {
            bytes_taken: self.bytes_taken.saturating_add(more.bytes_taken),
            symbols: self.symbols.saturating_add(more.symbols),
            code_bits_walked: self.code_bits_walked.saturating_add(more.code_bits_walked),
            matches: self.matches.saturating_add(more.matches),
            copying_runs: self.copying_runs.saturating_add(more.copying_runs),
            bytes_made: self.bytes_made.saturating_add(more.bytes_made),
            audio_bytes_predicted: self
                .audio_bytes_predicted
                .saturating_add(more.audio_bytes_predicted),
            bytes_searched_for_calls: self
                .bytes_searched_for_calls
                .saturating_add(more.bytes_searched_for_calls),
            calls_translated: self.calls_translated.saturating_add(more.calls_translated),
        }
    }

    fn instructions(self, by: Codec) -> u64 {
        let of_the_codec = by.instructions();
        all_of(&[
            (self.bytes_taken, of_the_codec.byte_taken),
            (self.symbols, of_the_codec.symbol),
            (self.code_bits_walked, of_the_codec.code_bit_walked),
            (self.matches, of_the_codec.copied_match),
            (self.copying_runs, INSTRUCTIONS_FOR_A_COPYING_RUN),
            (self.bytes_made, INSTRUCTIONS_FOR_A_BYTE_MADE),
            (
                self.audio_bytes_predicted,
                INSTRUCTIONS_FOR_A_PREDICTED_AUDIO_BYTE,
            ),
            (
                self.bytes_searched_for_calls,
                INSTRUCTIONS_FOR_A_BYTE_SEARCHED_FOR_CALLS,
            ),
            (self.calls_translated, INSTRUCTIONS_FOR_A_CALL_TRANSLATED),
        ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarFilter {
    Audio,
    Picture,
    Itanium,
    Code,
    Delta,
    Copied,
}

impl RarFilter {
    const fn instructions_for_a_block(self) -> u64 {
        match self {
            Self::Audio | Self::Picture | Self::Itanium | Self::Code | Self::Delta => {
                INSTRUCTIONS_FOR_A_RAR_FILTER_APPLIED
            }
            Self::Copied => 0,
        }
    }

    const fn instructions_for_a_byte(self) -> u64 {
        match self {
            Self::Audio => INSTRUCTIONS_FOR_A_BYTE_OF_RAR_AUDIO_FILTERED,
            Self::Picture => INSTRUCTIONS_FOR_A_BYTE_OF_A_RAR_PICTURE_FILTERED,
            Self::Itanium => INSTRUCTIONS_FOR_A_BYTE_OF_ITANIUM_CODE_FILTERED,
            Self::Code => INSTRUCTIONS_FOR_A_BYTE_OF_CODE_FILTERED,
            Self::Delta => INSTRUCTIONS_FOR_A_DELTA_BYTE_FILTERED,
            Self::Copied => INSTRUCTIONS_FOR_A_BYTE_COPIED_TO_A_RAR_FILTER,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FourStreamsJoined {
    pub bytes_passed: u64,
    pub bytes_weighed: u64,
    pub targets: u64,
}

impl FourStreamsJoined {
    fn instructions(self) -> u64 {
        all_of(&[
            (
                self.bytes_passed,
                INSTRUCTIONS_FOR_A_BYTE_PASSED_TO_A_BRANCH,
            ),
            (self.bytes_weighed, INSTRUCTIONS_FOR_A_BRANCH_WEIGHED),
            (self.targets, INSTRUCTIONS_FOR_A_TARGET_JOINED),
        ])
    }
}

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
    CabinetFile,
    MszipFolderOpened,
    LzxFolderOpened,
    LzxStartedAfresh,
    LzxWindowFilledAgain { bytes: u64 },
    HelpFileChunk,
    HelpFileEntry { bytes: u64 },
    HelpFileStretch,
    HelpFileStretchesSorted { looks: u64 },
    HelpFileStep,
    HelpFileIntervalBegun,
    HelpFileIntervalLookedUp,
    QuantumFolderOpened,
    KeptStretchesJoined { stretches: u64 },
    KeptStretchesRead { stretches: u64 },
    Decoded { by: Codec, decoded: Decoded },
    JoinedFromFourStreams(FourStreamsJoined),
    Unpacked(UnpackingSteps),
    FiltersUndone { filters: u64, bytes: u64 },
    BranchesConvertedAgain { bytes: u64, steps: u64 },
    CheckedByCrc64 { bytes: u64 },
    CheckedBySha256 { bytes: u64 },
    Lzw { codes: u64, bytes: u64 },
    Ppmd { symbols: u64, steps: u64 },
    RarFilterRead { bytes: u64 },
    RarFiltersWalked { filters: u64 },
    RarFiltered { by: RarFilter, bytes: u64 },
}

impl DecodingWork {
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(match self {
            Self::Unpacked(steps) => steps.instructions(),
            Self::Kept { bytes } => bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_KEPT),
            Self::Inflated { from_bytes, bytes } => instructions_to_inflate(from_bytes, bytes),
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
            Self::CabinetFile => INSTRUCTIONS_FOR_A_CABINET_FILE,
            Self::MszipFolderOpened => INSTRUCTIONS_FOR_AN_MSZIP_FOLDER_OPENED,
            Self::LzxFolderOpened => INSTRUCTIONS_FOR_AN_LZX_FOLDER_OPENED,
            Self::LzxStartedAfresh => INSTRUCTIONS_FOR_LZX_STARTED_AFRESH,
            Self::LzxWindowFilledAgain { bytes } => {
                bytes.div_ceil(BYTES_OF_AN_LZX_WINDOW_FILLED_AGAIN_FOR_ONE_INSTRUCTION)
            }
            Self::HelpFileChunk => INSTRUCTIONS_FOR_A_HELP_FILE_CHUNK,
            Self::HelpFileEntry { bytes } => bytes
                .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_HELP_FILE_ENTRY)
                .saturating_add(INSTRUCTIONS_FOR_A_HELP_FILE_ENTRY),
            Self::HelpFileStretch => INSTRUCTIONS_FOR_A_HELP_FILE_STRETCH,
            Self::HelpFileStretchesSorted { looks } => {
                looks.saturating_mul(INSTRUCTIONS_FOR_A_LOOK_AT_A_HELP_FILE_STRETCH)
            }
            Self::HelpFileStep => INSTRUCTIONS_FOR_A_HELP_FILE_STEP,
            Self::HelpFileIntervalBegun => INSTRUCTIONS_FOR_A_HELP_FILE_INTERVAL_BEGUN,
            Self::HelpFileIntervalLookedUp => INSTRUCTIONS_FOR_A_HELP_FILE_INTERVAL_LOOKED_UP,
            Self::QuantumFolderOpened => INSTRUCTIONS_FOR_A_QUANTUM_FOLDER_OPENED,
            Self::KeptStretchesJoined { stretches } => {
                stretches.saturating_mul(INSTRUCTIONS_FOR_A_KEPT_STRETCH_JOINED)
            }
            Self::KeptStretchesRead { stretches } => {
                stretches.saturating_mul(INSTRUCTIONS_FOR_A_KEPT_STRETCH_READ)
            }
            Self::Decoded { by, decoded } => decoded.instructions(by),
            Self::JoinedFromFourStreams(joined) => joined.instructions(),
            Self::FiltersUndone { filters, bytes } => filters
                .saturating_mul(bytes)
                .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_WITH_A_FILTER_UNDONE),
            Self::BranchesConvertedAgain { bytes, steps } => bytes
                .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_CONVERTED_AGAIN)
                .saturating_add(steps.saturating_mul(INSTRUCTIONS_FOR_A_STEP_OF_CONVERTING_AGAIN)),
            Self::CheckedByCrc64 { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_CHECKED_BY_CRC_64)
            }
            Self::CheckedBySha256 { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_CHECKED_BY_SHA_256)
            }
            Self::Lzw { codes, bytes } => all_of(&[
                (codes, INSTRUCTIONS_FOR_AN_LZW_CODE),
                (bytes, INSTRUCTIONS_FOR_A_BYTE_LZW_CODES_MAKE),
            ]),
            Self::Ppmd { symbols, steps } => symbols
                .saturating_mul(INSTRUCTIONS_FOR_A_PPMD_SYMBOL)
                .saturating_add(steps.saturating_mul(INSTRUCTIONS_FOR_A_PPMD_STEP)),
            Self::RarFilterRead { bytes } => bytes
                .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_RAR_FILTER_READ)
                .saturating_add(INSTRUCTIONS_FOR_A_RAR_FILTER_READ),
            Self::RarFiltersWalked { filters } => {
                filters.saturating_mul(INSTRUCTIONS_FOR_A_WAITING_RAR_FILTER_WALKED)
            }
            Self::RarFiltered { by, bytes } => bytes
                .saturating_mul(by.instructions_for_a_byte())
                .saturating_add(by.instructions_for_a_block()),
        })
    }
}

fn instructions_to_inflate(from_bytes: u64, bytes: u64) -> u64 {
    let symbols = bytes
        .saturating_mul(MOST_INSTRUCTIONS_FOR_THE_SYMBOLS_OF_A_BYTE_INFLATED)
        .min(from_bytes.saturating_mul(MOST_INSTRUCTIONS_FOR_THE_SYMBOLS_IN_A_BYTE_INFLATED_FROM));
    bytes
        .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_INFLATED)
        .saturating_add(symbols)
}

#[cfg(test)]
mod tests {
    use super::DecodingWork;

    #[test]
    fn lzw_codes_and_the_bytes_they_make_are_each_charged() {
        let decoded = |codes, bytes| DecodingWork::Lzw { codes, bytes }.parts();
        assert_eq!(decoded(0, 0), 0);
        assert!(decoded(1_000, 0) > 0);
        assert!(decoded(0, 1_000) > 0);
    }
}
