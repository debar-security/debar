use std::cell::{Cell, RefCell};
use std::rc::Rc;

use debar_platform::input::InputError;
use debar_platform::spill::PAGE_BYTES;

use crate::scan_stop::{ScanStop, StopReason};
use crate::verification::{Examined, Kept};

pub(crate) const PARTS_OF_A_UNIT: u64 = 1024;
const BYTES_READ_FOR_A_UNIT: u64 = 1024;
const BYTES_DECODED_FOR_A_UNIT: u64 = 256;
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 256;
const BYTES_CONVERTED_AGAIN_FOR_A_UNIT: u64 = 2;
const BYTES_SEARCHED_FOR_A_UNIT: u64 = 256;
const PARTS_FOR_A_BYTE_READ: u64 = PARTS_OF_A_UNIT / BYTES_READ_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DECODED: u64 = PARTS_OF_A_UNIT / BYTES_DECODED_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_DIGESTED: u64 = PARTS_OF_A_UNIT / BYTES_DIGESTED_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_CONVERTED_AGAIN: u64 = PARTS_OF_A_UNIT / BYTES_CONVERTED_AGAIN_FOR_A_UNIT;
const PARTS_FOR_A_BYTE_SEARCHED: u64 = PARTS_OF_A_UNIT / BYTES_SEARCHED_FOR_A_UNIT;
const LEAST_PARTS_FOR_A_READ: u64 = PARTS_OF_A_UNIT * 17 / 4;
pub const INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS: u64 = 35;
const INSTRUCTIONS_FOR_AN_INFLATED_BLOCK: u64 = 20_000;
const INSTRUCTIONS_FOR_A_DEFLATE_BLOCK: u64 = 610;
const INSTRUCTIONS_FOR_AN_LZX_BLOCK: u64 = INSTRUCTIONS_FOR_A_DEFLATE_BLOCK;
const INSTRUCTIONS_FOR_A_QUANTUM_BLOCK: u64 = 150;
const INSTRUCTIONS_FOR_A_BYTE_PASSED_OVER_AFTER_A_QUANTUM_FRAME: u64 = 80;
const INSTRUCTIONS_FOR_A_QUANTUM_SYMBOL: u64 = 400;
const INSTRUCTIONS_FOR_A_QUANTUM_MODEL_SYMBOL_HALVED: u64 = 10;
const INSTRUCTIONS_FOR_TWO_QUANTUM_MODEL_SYMBOLS_ORDERED: u64 = 10;
const INSTRUCTIONS_FOR_A_RAR_BLOCK: u64 = INSTRUCTIONS_FOR_A_DEFLATE_BLOCK;
const INSTRUCTIONS_FOR_A_DEFLATE_LOOKUP_LENGTH: u64 = 140;
const INSTRUCTIONS_FOR_A_DEFLATE_SYMBOL: u64 = 160;
const INSTRUCTIONS_FOR_A_DEFLATE_HEADER_BIT_READ: u64 = 44;
const INSTRUCTIONS_FOR_A_CANONICAL_CODE_LENGTH: u64 = 110;
const INSTRUCTIONS_FOR_A_CODE_LOOKUP_LENGTH: u64 = 12;
const INSTRUCTIONS_FOR_A_CODE_LOOKUP_ENTRY: u64 = 18;
const INSTRUCTIONS_FOR_A_CACHED_PREFIX: u64 = 320;
const INSTRUCTIONS_FOR_A_RAR15_STEP: u64 = 240;
const INSTRUCTIONS_FOR_A_BZIP2_BLOCK: u64 = 5_000;
const INSTRUCTIONS_FOR_A_COMPRESSED_MEMBER: u64 = 18_000;
const INSTRUCTIONS_FOR_A_CONTENT_OUTPUT: u64 = 4_000;
const INSTRUCTIONS_FOR_AN_OBJECT_TAKEN_UP: u64 = 280_000;
const INSTRUCTIONS_FOR_A_VIEW_TAKEN_UP: u64 = 70_000;
const INSTRUCTIONS_FOR_AN_EMBEDDED_FIND_CHECKED: u64 = 8_000;
const INSTRUCTIONS_FOR_AN_EXPRESSION_CHARACTER_COMPILED: u64 = 1_000;
const INSTRUCTIONS_FOR_A_COMPILED_BYTE: u64 = 14;
const INSTRUCTIONS_FOR_A_DOCUMENT_OBJECT_READ: u64 = 1_500;
const INSTRUCTIONS_FOR_A_DOCUMENT_BYTE_EXAMINED: u64 = 50;
const INSTRUCTIONS_FOR_A_DOCUMENT_SEARCH: u64 = 600;
const INSTRUCTIONS_FOR_AN_XZ_BLOCK: u64 = 6_200;
const INSTRUCTIONS_FOR_AN_LZMA2_CHUNK: u64 = 6_000;
const INSTRUCTIONS_FOR_AN_LZMA2_DECODER: u64 = 770;
const INSTRUCTIONS_FOR_AN_LZMA_MODEL: u64 = 3_900;
const INSTRUCTIONS_FOR_AN_LZMA_LITERAL_CODER: u64 = 134;
const INSTRUCTIONS_FOR_A_SIGNATURE_PLACED: u64 = 60;
const INSTRUCTIONS_FOR_A_SIGNATURE_CANDIDATE: u64 = 350;
const INSTRUCTIONS_FOR_A_CANDIDATE_VERIFIED: u64 = 550;
const INSTRUCTIONS_FOR_A_PART_CHAINED: u64 = 900;
const INSTRUCTIONS_FOR_A_PART_END_WEIGHED: u64 = 60;
const INSTRUCTIONS_FOR_A_CANDIDATE_KEPT_WAITING: u64 = 3_000;
const INSTRUCTIONS_FOR_A_PLACE_MOVED_IN_ORDER: u64 = 80;
const INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_READ: u64 = 500;
const INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_TESTED: u64 = 20;
const INSTRUCTIONS_FOR_AN_AUTOMATON_OPENED: u64 = 6_500;
const INSTRUCTIONS_FOR_AN_EXPRESSION_SEARCH_STARTED: u64 = 250;
const INSTRUCTIONS_FOR_AN_AUTOMATON_STEP: u64 = 12;
const INSTRUCTIONS_FOR_AN_AUTOMATON_LEAP: u64 = 60;
const INSTRUCTIONS_FOR_AN_AUTOMATON_STOP: u64 = 40;
const INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STEP: u64 = 35;
const INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STOP: u64 = 80;
const INSTRUCTIONS_FOR_A_STATE_MADE: u64 = 2_000;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_COPIED_AUTOMATON: u64 = 1;
const INSTRUCTIONS_FOR_A_STATE_COMPILED: u64 = 1_000;
const INSTRUCTIONS_FOR_EACH_STATE_IN_A_STATE_MADE: u64 = 75;
const INSTRUCTIONS_FOR_A_TYPE_FOUND: u64 = 3_900;
const INSTRUCTIONS_FOR_A_WORD_SEARCHED: u64 = 10;
const BYTES_IN_A_SEARCHED_WORD: u64 = 8;
const INSTRUCTIONS_FOR_A_BYTE_COMPARED: u64 = 10;
const INSTRUCTIONS_FOR_AN_ANCHOR_SEARCH_STEP: u64 = 16;
const INSTRUCTIONS_FOR_A_LONG_ANCHOR_LOOKUP: u64 = 200;
const INSTRUCTIONS_FOR_A_LONG_ANCHOR_MISMATCHED: u64 = 5;
const INSTRUCTIONS_FOR_A_SHORT_ANCHOR_LOOKUP: u64 = 150;
const INSTRUCTIONS_FOR_A_SECOND_PASS_LOOKUP: u64 = 64;
const INSTRUCTIONS_FOR_A_SECOND_PASS_ANCHOR_COMPARED: u64 = 18;
const INSTRUCTIONS_FOR_A_HIT_TESTED: u64 = 60;
const INSTRUCTIONS_FOR_A_PROGRAM_PASSED_OVER: u64 = 40;
const INSTRUCTIONS_FOR_A_DECODED_PIXEL: u64 = 150;
const INSTRUCTIONS_FOR_A_PICTURE_PIXEL: u64 = 8;
const INSTRUCTIONS_FOR_A_PICTURE_ROW: u64 = 400;
const INSTRUCTIONS_FOR_A_SHRINKING_TERM: u64 = 2;
const INSTRUCTIONS_FOR_A_KERNEL_EVALUATION: u64 = 300;
const INSTRUCTIONS_FOR_A_PROFILE_BYTE_INFLATED: u64 = 2;
const INSTRUCTIONS_FOR_A_PNG_BYTE_PARSED: u64 = 160;
const INSTRUCTIONS_FOR_A_GIF_BYTE_PARSED: u64 = 1_100;
const INSTRUCTIONS_FOR_A_JPEG_BYTE_PARSED: u64 = 100;
const INSTRUCTIONS_FOR_A_JPEG_BLOCK_SCANNED: u64 = 300;
const INSTRUCTIONS_FOR_A_JPEG_SEGMENT_READ: u64 = 450;
const INSTRUCTIONS_FOR_A_JPEG_HUFFMAN_TABLE_DERIVED: u64 = 40_000;
const INSTRUCTIONS_FOR_A_BMP_BYTE_PARSED: u64 = 100;
const INSTRUCTIONS_FOR_A_TIFF_BYTE_READ: u64 = 1;
const INSTRUCTIONS_FOR_A_TIFF_READ_HANDED: u64 = 150;
const INSTRUCTIONS_FOR_A_TIFF_BYTE_HANDED: u64 = 40;
const INSTRUCTIONS_FOR_A_TIFF_CHUNK_READ: u64 = 4_000;
const INSTRUCTIONS_FOR_A_TIFF_DECODER_STARTED: u64 = 400_000;
const INSTRUCTIONS_FOR_A_TIFF_DIRECTORY_ENTRY: u64 = 300;
const INSTRUCTIONS_FOR_A_TIFF_CLEAR_CODE: u64 = 9_000;
const INSTRUCTIONS_FOR_A_CIPHER_KEYED: u64 = 5_000;
const INSTRUCTIONS_FOR_A_BYTE_CIPHERED: u64 = 20;
const INSTRUCTIONS_FOR_A_TEXT_BYTE_NORMALISED: u64 = 24;
const INSTRUCTIONS_FOR_A_PAGE_READ: u64 = 3_000;
const INSTRUCTIONS_FOR_A_PAGE_BYTE_READ: u64 = 45;
const INSTRUCTIONS_FOR_A_PAGE_BYTE_STEPPED: u64 = 170;
const INSTRUCTIONS_FOR_A_TAG_ACTED_ON: u64 = 400;
const INSTRUCTIONS_FOR_AN_ARGUMENT_STORED: u64 = 700;
const INSTRUCTIONS_FOR_A_REFERENCE_WRITTEN: u64 = 500;
const INSTRUCTIONS_FOR_A_DATA_URI_OPENED: u64 = 6_000;
const INSTRUCTIONS_FOR_A_SCRIPT_STARTED: u64 = 8_000;
const INSTRUCTIONS_FOR_A_SCRIPT_BYTE_TOKENISED: u64 = 110;
const INSTRUCTIONS_FOR_A_SCRIPT_BYTE_DECODED: u64 = 90;
const INSTRUCTIONS_FOR_A_PACKED_WORD_BYTE_SEARCHED: u64 = 2;
const INSTRUCTIONS_FOR_A_PACKED_WORD_PASSED: u64 = 12;
const INSTRUCTIONS_FOR_A_PACKED_WORD_LOOKED_UP: u64 = 300;
const INSTRUCTIONS_FOR_A_SCRIPT_TOKEN_VISITED: u64 = 45;
const INSTRUCTIONS_FOR_A_SCRIPT_BLOCK_PASSED: u64 = 60;
const INSTRUCTIONS_FOR_A_SCRIPT_TEXT_BYTE_STORED: u64 = 4;
const INSTRUCTIONS_FOR_A_NAME_COMPARED: u64 = 250;
const INSTRUCTIONS_FOR_A_NAME_BYTE_COMPARED: u64 = 1;
const INSTRUCTIONS_FOR_A_SCOPE_PLACED: u64 = 60;
const INSTRUCTIONS_FOR_A_DECLARATION_PLACED: u64 = 200;
const INSTRUCTIONS_FOR_A_NUMBER_SOUGHT: u64 = 10;
const INSTRUCTIONS_FOR_A_FLOAT_CONVERTED: u64 = 2_800;
const INSTRUCTIONS_FOR_AN_INTEGER_CONVERTED: u64 = 250;
const INSTRUCTIONS_FOR_AN_OPERATOR_FOUND: u64 = 500;
const INSTRUCTIONS_FOR_A_VIEW_BYTE_WRITTEN: u64 = 4;
const INSTRUCTIONS_FOR_A_STYLE_SEARCH: u64 = 600;
const INSTRUCTIONS_FOR_A_STYLE_BYTE_SEARCHED: u64 = 9;
const INSTRUCTIONS_FOR_A_STYLE_CLUSTER_VISITED: u64 = 500;
const INSTRUCTIONS_FOR_A_LINK_CHECKED: u64 = 22_000;
const INSTRUCTIONS_FOR_A_LINK_EXPRESSION_TRIED: u64 = 4_500;
const INSTRUCTIONS_FOR_A_LINK_BYTE_CLEANED: u64 = 20;
const INSTRUCTIONS_FOR_A_LINK_BYTE_SEARCHED: u64 = 14;
const INSTRUCTIONS_FOR_A_LINK_BYTE_DIGESTED: u64 = 30;
const INSTRUCTIONS_FOR_A_LINK_RULE_READ: u64 = 1_400;
const WORK_REFUSED: u64 = 1 << 63;
const WORK_BETWEEN_STOP_CHECKS: u64 = 4_096;
const PARTS_BETWEEN_STOP_CHECKS: u64 = WORK_BETWEEN_STOP_CHECKS * PARTS_OF_A_UNIT;
const MOST_UNITS_CHARGED_AT_ONCE: u64 = 65_536;
const MOST_PARTS_CHARGED_AT_ONCE: u64 = MOST_UNITS_CHARGED_AT_ONCE * PARTS_OF_A_UNIT;
const PARTS_FOR_A_BYTE_MATCHED_BEYOND_ITS_READ: u64 = PARTS_OF_A_UNIT - PARTS_FOR_A_BYTE_READ;
pub const UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL: u64 = 136;
const PARTS_FOR_A_PAGE_OPENED_FROM_THE_SPILL: u64 =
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
    ConvertedAgain,
    Searched,
}

impl ByteWork {
    #[must_use]
    pub const fn most_bytes_charged_at_once(self) -> u64 {
        match MOST_PARTS_CHARGED_AT_ONCE.checked_div(self.parts_for_a_byte()) {
            Some(bytes) => bytes,
            None => MOST_PARTS_CHARGED_AT_ONCE,
        }
    }

    fn parts_for_one_charge_of(self, bytes: u64) -> u64 {
        let parts = bytes.saturating_mul(self.parts_for_a_byte());
        match self {
            Self::Read => parts.max(LEAST_PARTS_FOR_A_READ),
            Self::MatchedBeyondItsRead
            | Self::Decoded
            | Self::Digested
            | Self::ConvertedAgain
            | Self::Searched => parts,
        }
    }

    const fn parts_for_a_byte(self) -> u64 {
        match self {
            Self::Read => PARTS_FOR_A_BYTE_READ,
            Self::MatchedBeyondItsRead => PARTS_FOR_A_BYTE_MATCHED_BEYOND_ITS_READ,
            Self::Decoded => PARTS_FOR_A_BYTE_DECODED,
            Self::Digested => PARTS_FOR_A_BYTE_DIGESTED,
            Self::ConvertedAgain => PARTS_FOR_A_BYTE_CONVERTED_AGAIN,
            Self::Searched => PARTS_FOR_A_BYTE_SEARCHED,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupWork {
    InflatedBlock,
    DeflateBlock,
    LzxBlock,
    QuantumBlock,
    BytePassedOverAfterAQuantumFrame,
    QuantumSymbol,
    QuantumModelShrunk {
        symbols: usize,
        sorted: bool,
    },
    RarBlock,
    DeflateLookupTables {
        lengths: usize,
    },
    DeflateSymbols {
        symbols: usize,
    },
    DeflateHeaderRead {
        bits: usize,
    },
    CanonicalCodeTable {
        lengths: usize,
    },
    CodeLookupTable {
        lengths: usize,
        entries: usize,
    },
    PrefixCache {
        prefixes: usize,
    },
    Rar15Step,
    Bzip2Block,
    CompressedMember,
    ContentOutput,
    ObjectTakenUp,
    ViewTakenUp,
    EmbeddedFindChecked,
    ExpressionCompiled {
        text: usize,
        compiled_bytes: usize,
    },
    DocumentWalk {
        objects_read: u64,
        bytes_examined: u64,
        searches: u64,
    },
    XzBlock,
    Lzma2Chunk,
    Lzma2Decoder,
    LzmaModel {
        literal_coders: u64,
    },
    PictureFingerprint(PictureCounts),
    CipherKeyed,
    Ciphered {
        bytes: u64,
    },
    TextNormalised {
        bytes: u64,
    },
    PageSteps {
        instructions: u64,
    },
    LinkRulesRead {
        rules: u64,
    },
    LinkChecked {
        bytes_cleaned: u64,
        expressions_tried: u64,
        bytes_searched: u64,
        bytes_digested: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageStep {
    PageRead,
    PageByteRead,
    PageByteStepped,
    TagActedOn,
    ArgumentStored,
    ReferenceWritten,
    DataUriOpened,
    ScriptStarted,
    ScriptByteTokenised,
    ScriptByteDecoded,
    PackedWordByteSearched,
    PackedWordPassed,
    PackedWordLookedUp,
    ScriptTokenVisited,
    ScriptBlockPassed,
    ScriptTextByteStored,
    NameCompared,
    NameByteCompared,
    ScopePlaced,
    DeclarationPlaced,
    NumberSought,
    FloatConverted,
    IntegerConverted,
    OperatorFound,
    ViewByteWritten,
    StyleSearch,
    StyleByteSearched,
    StyleClusterVisited,
}

impl PageStep {
    #[inline]
    #[must_use]
    pub fn instructions(self, count: usize) -> u64 {
        as_count(count).saturating_mul(match self {
            Self::PageRead => INSTRUCTIONS_FOR_A_PAGE_READ,
            Self::PageByteRead => INSTRUCTIONS_FOR_A_PAGE_BYTE_READ,
            Self::PageByteStepped => INSTRUCTIONS_FOR_A_PAGE_BYTE_STEPPED,
            Self::TagActedOn => INSTRUCTIONS_FOR_A_TAG_ACTED_ON,
            Self::ArgumentStored => INSTRUCTIONS_FOR_AN_ARGUMENT_STORED,
            Self::ReferenceWritten => INSTRUCTIONS_FOR_A_REFERENCE_WRITTEN,
            Self::DataUriOpened => INSTRUCTIONS_FOR_A_DATA_URI_OPENED,
            Self::ScriptStarted => INSTRUCTIONS_FOR_A_SCRIPT_STARTED,
            Self::ScriptByteTokenised => INSTRUCTIONS_FOR_A_SCRIPT_BYTE_TOKENISED,
            Self::ScriptByteDecoded => INSTRUCTIONS_FOR_A_SCRIPT_BYTE_DECODED,
            Self::PackedWordByteSearched => INSTRUCTIONS_FOR_A_PACKED_WORD_BYTE_SEARCHED,
            Self::PackedWordPassed => INSTRUCTIONS_FOR_A_PACKED_WORD_PASSED,
            Self::PackedWordLookedUp => INSTRUCTIONS_FOR_A_PACKED_WORD_LOOKED_UP,
            Self::ScriptTokenVisited => INSTRUCTIONS_FOR_A_SCRIPT_TOKEN_VISITED,
            Self::ScriptBlockPassed => INSTRUCTIONS_FOR_A_SCRIPT_BLOCK_PASSED,
            Self::ScriptTextByteStored => INSTRUCTIONS_FOR_A_SCRIPT_TEXT_BYTE_STORED,
            Self::NameCompared => INSTRUCTIONS_FOR_A_NAME_COMPARED,
            Self::NameByteCompared => INSTRUCTIONS_FOR_A_NAME_BYTE_COMPARED,
            Self::ScopePlaced => INSTRUCTIONS_FOR_A_SCOPE_PLACED,
            Self::DeclarationPlaced => INSTRUCTIONS_FOR_A_DECLARATION_PLACED,
            Self::NumberSought => INSTRUCTIONS_FOR_A_NUMBER_SOUGHT,
            Self::FloatConverted => INSTRUCTIONS_FOR_A_FLOAT_CONVERTED,
            Self::IntegerConverted => INSTRUCTIONS_FOR_AN_INTEGER_CONVERTED,
            Self::OperatorFound => INSTRUCTIONS_FOR_AN_OPERATOR_FOUND,
            Self::ViewByteWritten => INSTRUCTIONS_FOR_A_VIEW_BYTE_WRITTEN,
            Self::StyleSearch => INSTRUCTIONS_FOR_A_STYLE_SEARCH,
            Self::StyleByteSearched => INSTRUCTIONS_FOR_A_STYLE_BYTE_SEARCHED,
            Self::StyleClusterVisited => INSTRUCTIONS_FOR_A_STYLE_CLUSTER_VISITED,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PictureCounts {
    pub decoded_pixels: u64,
    pub picture_pixels: u64,
    pub rows: u64,
    pub shrinking_terms: u64,
    pub kernel_evaluations: u64,
    pub profile_bytes_inflated: u64,
    pub png_bytes_parsed: u64,
    pub gif_bytes_parsed: u64,
    pub jpeg_bytes_parsed: u64,
    pub jpeg_blocks_scanned: u64,
    pub jpeg_segments_read: u64,
    pub jpeg_huffman_tables_derived: u64,
    pub bmp_bytes_parsed: u64,
    pub tiff_bytes_read: u64,
    pub tiff_reads_handed: u64,
    pub tiff_bytes_handed: u64,
    pub tiff_chunks_read: u64,
    pub tiff_decoders_started: u64,
    pub tiff_directory_entries: u64,
    pub tiff_clear_codes: u64,
}

impl PictureCounts {
    pub const NONE: Self = Self {
        decoded_pixels: 0,
        picture_pixels: 0,
        rows: 0,
        shrinking_terms: 0,
        kernel_evaluations: 0,
        profile_bytes_inflated: 0,
        png_bytes_parsed: 0,
        gif_bytes_parsed: 0,
        jpeg_bytes_parsed: 0,
        jpeg_blocks_scanned: 0,
        jpeg_segments_read: 0,
        jpeg_huffman_tables_derived: 0,
        bmp_bytes_parsed: 0,
        tiff_bytes_read: 0,
        tiff_reads_handed: 0,
        tiff_bytes_handed: 0,
        tiff_chunks_read: 0,
        tiff_decoders_started: 0,
        tiff_directory_entries: 0,
        tiff_clear_codes: 0,
    };

    fn instructions(self) -> u64 {
        [
            (self.decoded_pixels, INSTRUCTIONS_FOR_A_DECODED_PIXEL),
            (self.picture_pixels, INSTRUCTIONS_FOR_A_PICTURE_PIXEL),
            (self.rows, INSTRUCTIONS_FOR_A_PICTURE_ROW),
            (self.shrinking_terms, INSTRUCTIONS_FOR_A_SHRINKING_TERM),
            (
                self.kernel_evaluations,
                INSTRUCTIONS_FOR_A_KERNEL_EVALUATION,
            ),
            (
                self.profile_bytes_inflated,
                INSTRUCTIONS_FOR_A_PROFILE_BYTE_INFLATED,
            ),
            (self.png_bytes_parsed, INSTRUCTIONS_FOR_A_PNG_BYTE_PARSED),
            (self.gif_bytes_parsed, INSTRUCTIONS_FOR_A_GIF_BYTE_PARSED),
            (self.jpeg_bytes_parsed, INSTRUCTIONS_FOR_A_JPEG_BYTE_PARSED),
            (
                self.jpeg_blocks_scanned,
                INSTRUCTIONS_FOR_A_JPEG_BLOCK_SCANNED,
            ),
            (
                self.jpeg_segments_read,
                INSTRUCTIONS_FOR_A_JPEG_SEGMENT_READ,
            ),
            (
                self.jpeg_huffman_tables_derived,
                INSTRUCTIONS_FOR_A_JPEG_HUFFMAN_TABLE_DERIVED,
            ),
            (self.bmp_bytes_parsed, INSTRUCTIONS_FOR_A_BMP_BYTE_PARSED),
            (self.tiff_bytes_read, INSTRUCTIONS_FOR_A_TIFF_BYTE_READ),
            (self.tiff_reads_handed, INSTRUCTIONS_FOR_A_TIFF_READ_HANDED),
            (self.tiff_bytes_handed, INSTRUCTIONS_FOR_A_TIFF_BYTE_HANDED),
            (self.tiff_chunks_read, INSTRUCTIONS_FOR_A_TIFF_CHUNK_READ),
            (
                self.tiff_decoders_started,
                INSTRUCTIONS_FOR_A_TIFF_DECODER_STARTED,
            ),
            (
                self.tiff_directory_entries,
                INSTRUCTIONS_FOR_A_TIFF_DIRECTORY_ENTRY,
            ),
            (self.tiff_clear_codes, INSTRUCTIONS_FOR_A_TIFF_CLEAR_CODE),
        ]
        .iter()
        .map(|(count, instructions)| count.saturating_mul(*instructions))
        .fold(0, u64::saturating_add)
    }
}

impl SetupWork {
    fn parts(self) -> u64 {
        parts_for_instructions(self.instructions())
    }

    fn instructions(self) -> u64 {
        match self {
            Self::InflatedBlock => INSTRUCTIONS_FOR_AN_INFLATED_BLOCK,
            Self::DeflateBlock => INSTRUCTIONS_FOR_A_DEFLATE_BLOCK,
            Self::LzxBlock => INSTRUCTIONS_FOR_AN_LZX_BLOCK,
            Self::QuantumBlock => INSTRUCTIONS_FOR_A_QUANTUM_BLOCK,
            Self::BytePassedOverAfterAQuantumFrame => {
                INSTRUCTIONS_FOR_A_BYTE_PASSED_OVER_AFTER_A_QUANTUM_FRAME
            }
            Self::QuantumSymbol => INSTRUCTIONS_FOR_A_QUANTUM_SYMBOL,
            Self::QuantumModelShrunk { symbols, sorted } => {
                let symbols = as_count(symbols);
                if sorted {
                    symbols
                        .saturating_mul(symbols)
                        .saturating_mul(INSTRUCTIONS_FOR_TWO_QUANTUM_MODEL_SYMBOLS_ORDERED)
                        >> 1
                } else {
                    symbols.saturating_mul(INSTRUCTIONS_FOR_A_QUANTUM_MODEL_SYMBOL_HALVED)
                }
            }
            Self::RarBlock => INSTRUCTIONS_FOR_A_RAR_BLOCK,
            Self::DeflateLookupTables { lengths } => {
                as_count(lengths).saturating_mul(INSTRUCTIONS_FOR_A_DEFLATE_LOOKUP_LENGTH)
            }
            Self::DeflateSymbols { symbols } => {
                as_count(symbols).saturating_mul(INSTRUCTIONS_FOR_A_DEFLATE_SYMBOL)
            }
            Self::DeflateHeaderRead { bits } => {
                as_count(bits).saturating_mul(INSTRUCTIONS_FOR_A_DEFLATE_HEADER_BIT_READ)
            }
            Self::CanonicalCodeTable { lengths } => {
                as_count(lengths).saturating_mul(INSTRUCTIONS_FOR_A_CANONICAL_CODE_LENGTH)
            }
            Self::CodeLookupTable { lengths, entries } => as_count(lengths)
                .saturating_mul(INSTRUCTIONS_FOR_A_CODE_LOOKUP_LENGTH)
                .saturating_add(
                    as_count(entries).saturating_mul(INSTRUCTIONS_FOR_A_CODE_LOOKUP_ENTRY),
                ),
            Self::PrefixCache { prefixes } => {
                as_count(prefixes).saturating_mul(INSTRUCTIONS_FOR_A_CACHED_PREFIX)
            }
            Self::Rar15Step => INSTRUCTIONS_FOR_A_RAR15_STEP,
            Self::Bzip2Block => INSTRUCTIONS_FOR_A_BZIP2_BLOCK,
            Self::CompressedMember => INSTRUCTIONS_FOR_A_COMPRESSED_MEMBER,
            Self::ContentOutput => INSTRUCTIONS_FOR_A_CONTENT_OUTPUT,
            Self::ObjectTakenUp => INSTRUCTIONS_FOR_AN_OBJECT_TAKEN_UP,
            Self::ViewTakenUp => INSTRUCTIONS_FOR_A_VIEW_TAKEN_UP,
            Self::EmbeddedFindChecked => INSTRUCTIONS_FOR_AN_EMBEDDED_FIND_CHECKED,
            Self::ExpressionCompiled {
                text,
                compiled_bytes,
            } => as_count(text)
                .saturating_mul(INSTRUCTIONS_FOR_AN_EXPRESSION_CHARACTER_COMPILED)
                .saturating_add(
                    as_count(compiled_bytes).saturating_mul(INSTRUCTIONS_FOR_A_COMPILED_BYTE),
                ),
            Self::DocumentWalk {
                objects_read,
                bytes_examined,
                searches,
            } => objects_read
                .saturating_mul(INSTRUCTIONS_FOR_A_DOCUMENT_OBJECT_READ)
                .saturating_add(
                    bytes_examined.saturating_mul(INSTRUCTIONS_FOR_A_DOCUMENT_BYTE_EXAMINED),
                )
                .saturating_add(searches.saturating_mul(INSTRUCTIONS_FOR_A_DOCUMENT_SEARCH)),
            Self::XzBlock => INSTRUCTIONS_FOR_AN_XZ_BLOCK,
            Self::Lzma2Chunk => INSTRUCTIONS_FOR_AN_LZMA2_CHUNK,
            Self::Lzma2Decoder => INSTRUCTIONS_FOR_AN_LZMA2_DECODER,
            Self::LzmaModel { literal_coders } => literal_coders
                .saturating_mul(INSTRUCTIONS_FOR_AN_LZMA_LITERAL_CODER)
                .saturating_add(INSTRUCTIONS_FOR_AN_LZMA_MODEL),
            Self::PictureFingerprint(counts) => counts.instructions(),
            Self::CipherKeyed => INSTRUCTIONS_FOR_A_CIPHER_KEYED,
            Self::Ciphered { bytes } => bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_CIPHERED),
            Self::TextNormalised { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_TEXT_BYTE_NORMALISED)
            }
            Self::PageSteps { instructions } => instructions,
            Self::LinkRulesRead { rules } => {
                rules.saturating_mul(INSTRUCTIONS_FOR_A_LINK_RULE_READ)
            }
            Self::LinkChecked {
                bytes_cleaned,
                expressions_tried,
                bytes_searched,
                bytes_digested,
            } => bytes_cleaned
                .saturating_mul(INSTRUCTIONS_FOR_A_LINK_BYTE_CLEANED)
                .saturating_add(
                    expressions_tried.saturating_mul(INSTRUCTIONS_FOR_A_LINK_EXPRESSION_TRIED),
                )
                .saturating_add(
                    bytes_searched.saturating_mul(INSTRUCTIONS_FOR_A_LINK_BYTE_SEARCHED),
                )
                .saturating_add(
                    bytes_digested.saturating_mul(INSTRUCTIONS_FOR_A_LINK_BYTE_DIGESTED),
                )
                .saturating_add(INSTRUCTIONS_FOR_A_LINK_CHECKED),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CandidateWork {
    Placed { signatures: u64 },
    Found { candidates: u64 },
    TypeFound,
    Examined(Examined),
    Verified { examined: Examined, kept: Kept },
}

impl Examined {
    fn instructions(self) -> u64 {
        let Self {
            searched,
            compared,
            verified,
        } = self;
        searched
            .saturating_mul(INSTRUCTIONS_FOR_A_WORD_SEARCHED)
            .div_ceil(BYTES_IN_A_SEARCHED_WORD)
            .saturating_add(compared.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_COMPARED))
            .saturating_add(verified.saturating_mul(INSTRUCTIONS_FOR_A_CANDIDATE_VERIFIED))
    }
}

impl Kept {
    fn instructions(self) -> u64 {
        let Self {
            parts_chained,
            part_ends_weighed,
            places_moved,
            waits,
        } = self;
        parts_chained
            .saturating_mul(INSTRUCTIONS_FOR_A_PART_CHAINED)
            .saturating_add(part_ends_weighed.saturating_mul(INSTRUCTIONS_FOR_A_PART_END_WEIGHED))
            .saturating_add(places_moved.saturating_mul(INSTRUCTIONS_FOR_A_PLACE_MOVED_IN_ORDER))
            .saturating_add(waits.saturating_mul(INSTRUCTIONS_FOR_A_CANDIDATE_KEPT_WAITING))
    }
}

impl CandidateWork {
    fn parts(self) -> u64 {
        match self {
            Self::Placed { signatures } => parts_for_instructions(
                signatures.saturating_mul(INSTRUCTIONS_FOR_A_SIGNATURE_PLACED),
            ),
            Self::Found { candidates } => parts_for_instructions(
                candidates.saturating_mul(INSTRUCTIONS_FOR_A_SIGNATURE_CANDIDATE),
            ),
            Self::TypeFound => parts_for_instructions(INSTRUCTIONS_FOR_A_TYPE_FOUND),
            Self::Examined(examined) => parts_for_instructions(examined.instructions()),
            Self::Verified { examined, kept } => {
                parts_for_instructions(examined.instructions().saturating_add(kept.instructions()))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryWork {
    SignaturesRead { signatures: usize },
    SignaturesTested { signatures: usize },
}

impl EntryWork {
    fn parts(self) -> u64 {
        parts_for_instructions(match self {
            Self::SignaturesRead { signatures } => {
                as_count(signatures).saturating_mul(INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_READ)
            }
            Self::SignaturesTested { signatures } => {
                as_count(signatures).saturating_mul(INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_TESTED)
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpressionWork {
    AutomatonOpened,
    AutomatonCopied { bytes: usize },
    TextCompiled { states: u32 },
    SearchStarted,
    Walked(Walked),
    StateMade { of_states: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Walked {
    InPlace(StepsWalked),
    Lazily(StepsWalked),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StepsWalked {
    pub stepped: u64,
    pub leaps: u64,
    pub stops: u64,
}

impl ExpressionWork {
    fn parts(self) -> u64 {
        parts_for_instructions(match self {
            Self::AutomatonOpened => INSTRUCTIONS_FOR_AN_AUTOMATON_OPENED,
            Self::AutomatonCopied { bytes } => {
                as_count(bytes).saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_COPIED_AUTOMATON)
            }
            Self::TextCompiled { states } => {
                u64::from(states).saturating_mul(INSTRUCTIONS_FOR_A_STATE_COMPILED)
            }
            Self::SearchStarted => INSTRUCTIONS_FOR_AN_EXPRESSION_SEARCH_STARTED,
            Self::Walked(Walked::InPlace(StepsWalked {
                stepped,
                leaps,
                stops,
            })) => stepped
                .saturating_mul(INSTRUCTIONS_FOR_AN_AUTOMATON_STEP)
                .saturating_add(leaps.saturating_mul(INSTRUCTIONS_FOR_AN_AUTOMATON_LEAP))
                .saturating_add(stops.saturating_mul(INSTRUCTIONS_FOR_AN_AUTOMATON_STOP)),
            Self::Walked(Walked::Lazily(StepsWalked { stepped, stops, .. })) => stepped
                .saturating_mul(INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STEP)
                .saturating_add(stops.saturating_mul(INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STOP)),
            Self::StateMade { of_states } => of_states
                .saturating_mul(INSTRUCTIONS_FOR_EACH_STATE_IN_A_STATE_MADE)
                .saturating_add(INSTRUCTIONS_FOR_A_STATE_MADE),
        })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProbedWork {
    pub long_anchor_lookups: u64,
    pub long_anchors_mismatched: u64,
    pub short_anchor_lookups: u64,
    pub anchor_search_steps: u64,
    pub hits_tested: u64,
    pub programs_passed_over: u64,
    pub second_pass_lookups: u64,
    pub second_pass_anchors_compared: u64,
}

impl ProbedWork {
    fn parts(&self) -> u64 {
        parts_for_instructions(
            self.long_anchor_lookups
                .saturating_mul(INSTRUCTIONS_FOR_A_LONG_ANCHOR_LOOKUP)
                .saturating_add(
                    self.long_anchors_mismatched
                        .saturating_mul(INSTRUCTIONS_FOR_A_LONG_ANCHOR_MISMATCHED),
                )
                .saturating_add(
                    self.short_anchor_lookups
                        .saturating_mul(INSTRUCTIONS_FOR_A_SHORT_ANCHOR_LOOKUP),
                )
                .saturating_add(
                    self.anchor_search_steps
                        .saturating_mul(INSTRUCTIONS_FOR_AN_ANCHOR_SEARCH_STEP),
                )
                .saturating_add(
                    self.hits_tested
                        .saturating_mul(INSTRUCTIONS_FOR_A_HIT_TESTED),
                )
                .saturating_add(
                    self.programs_passed_over
                        .saturating_mul(INSTRUCTIONS_FOR_A_PROGRAM_PASSED_OVER),
                )
                .saturating_add(
                    self.second_pass_lookups
                        .saturating_mul(INSTRUCTIONS_FOR_A_SECOND_PASS_LOOKUP),
                )
                .saturating_add(
                    self.second_pass_anchors_compared
                        .saturating_mul(INSTRUCTIONS_FOR_A_SECOND_PASS_ANCHOR_COMPARED),
                ),
        )
    }
}

const fn parts_for_instructions(instructions: u64) -> u64 {
    instructions
        .saturating_mul(PARTS_OF_A_UNIT)
        .div_ceil(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS)
}

fn as_count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

#[derive(Debug)]
struct Tally {
    spent_parts: Cell<u64>,
    reserved_parts: Cell<u64>,
    set_aside_parts: Cell<u64>,
    charging: Cell<bool>,
    stopping: Cell<bool>,
    checked_past: Cell<u64>,
    next_stop_check: Cell<u64>,
    stop: Option<ScanStop>,
    stopped_for: Cell<Option<StopReason>>,
    charged_instead: RefCell<Option<WorkMeter>>,
    redirected: Cell<bool>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReservedWork<'w>(&'w Cell<u64>);

impl ReservedWork<'_> {
    #[inline]
    #[must_use]
    pub(crate) fn burn(self, parts: u64) -> bool {
        let reserved = self.0.get();
        if reserved < parts {
            return false;
        }
        self.0.set(reserved.saturating_sub(parts));
        true
    }
}

#[derive(Debug, Clone)]
pub struct WorkMeter {
    tally: Rc<Tally>,
    allowed_parts: Option<u64>,
}

#[derive(Debug)]
pub struct WorkSetAside {
    meter: WorkMeter,
    parts: u64,
}

impl WorkSetAside {
    #[must_use]
    pub fn is_all_that_is_left(&self) -> bool {
        self.meter.refused_before_any_stop()
            && self.meter.stopped_for().is_none()
            && self.meter.allowance_once_taken_up(self) > self.meter.spent_in_parts()
    }
}

impl Drop for WorkSetAside {
    fn drop(&mut self) {
        let was_all_that_was_left = self.is_all_that_is_left();
        let tally = &self.meter.tally;
        tally
            .set_aside_parts
            .set(tally.set_aside_parts.get().saturating_sub(self.parts));
        if was_all_that_was_left {
            tally.spent_parts.set(self.meter.spent_in_parts());
        }
        self.meter.check_past();
    }
}

impl WorkMeter {
    #[must_use]
    pub fn unlimited() -> Self {
        Self::of(None)
    }

    #[must_use]
    pub fn allowing(units: u64) -> Self {
        Self::of(Some(units))
    }

    fn of(allowed: Option<u64>) -> Self {
        Self::stopped_by(allowed, None)
    }

    #[must_use]
    pub fn stopped_by(allowed: Option<u64>, stop: Option<ScanStop>) -> Self {
        let allowed_parts = allowed.map(|units| units.saturating_mul(PARTS_OF_A_UNIT));
        let next_stop_check = if stop.is_some() {
            PARTS_BETWEEN_STOP_CHECKS
        } else {
            u64::MAX
        };
        let work = Self {
            tally: Rc::new(Tally {
                spent_parts: Cell::new(0),
                reserved_parts: Cell::new(0),
                set_aside_parts: Cell::new(0),
                charging: Cell::new(true),
                stopping: Cell::new(true),
                checked_past: Cell::new(allowed_parts.unwrap_or(u64::MAX).min(next_stop_check)),
                next_stop_check: Cell::new(next_stop_check),
                stop,
                stopped_for: Cell::new(None),
                charged_instead: RefCell::new(None),
                redirected: Cell::new(false),
            }),
            allowed_parts,
        };
        work.stop_seen_now();
        work
    }

    #[must_use]
    pub fn stopped_for(&self) -> Option<StopReason> {
        self.tally.stopped_for.get()
    }

    pub fn stopped_as(&self, stopped_elsewhere: &Self) {
        let Some(reason) = stopped_elsewhere.stopped_for() else {
            return;
        };
        if self.tally.stopped_for.get().is_none() && self.refused_before_any_stop() {
            return;
        }
        if self.tally.stopped_for.get().is_none() {
            self.tally.stopped_for.set(Some(reason));
        }
        self.tally
            .spent_parts
            .set(self.tally.spent_parts.get() | WORK_REFUSED);
    }

    #[must_use]
    pub fn asked_to_stop(&self) -> bool {
        self.tally
            .stop
            .as_ref()
            .is_some_and(|stop| stop.requested().is_some())
    }

    fn stop_seen_now(&self) -> Option<StopReason> {
        let stop = self.tally.stop.as_ref()?;
        if let Some(reason) = self.tally.stopped_for.get() {
            return Some(reason);
        }
        if self.refused_before_any_stop() {
            return None;
        }
        let reason = stop.checked_at_work(self.spent())?;
        self.tally.stopped_for.set(Some(reason));
        self.tally
            .spent_parts
            .set(self.tally.spent_parts.get() | WORK_REFUSED);
        Some(reason)
    }

    #[must_use]
    pub fn set_aside(&self, units: u64) -> Option<WorkSetAside> {
        let charged_here = self.tally.charging.get() && self.tally.stopping.get();
        if !charged_here || self.ran_out() {
            return None;
        }
        let left = self
            .allowed_parts_now()?
            .saturating_sub(self.spent_in_parts());
        let parts = units.saturating_mul(PARTS_OF_A_UNIT).min(left);
        self.tally
            .set_aside_parts
            .set(self.tally.set_aside_parts.get().saturating_add(parts));
        self.check_past();
        Some(WorkSetAside {
            meter: self.clone(),
            parts,
        })
    }

    fn allowance_once_taken_up(&self, set_aside: &WorkSetAside) -> u64 {
        self.allowed_parts_now()
            .map_or(u64::MAX, |allowed| allowed.saturating_add(set_aside.parts))
    }

    fn allowed_parts_now(&self) -> Option<u64> {
        self.allowed_parts
            .map(|allowed| allowed.saturating_sub(self.tally.set_aside_parts.get()))
    }

    fn spent_in_parts(&self) -> u64 {
        self.tally.spent_parts.get() & !WORK_REFUSED
    }

    fn check_past(&self) {
        let allowance = match self.allowed_parts_now() {
            Some(allowed) if self.tally.stopping.get() => allowed,
            Some(_) | None => u64::MAX,
        };
        self.tally
            .checked_past
            .set(allowance.min(self.tally.next_stop_check.get()));
    }

    fn stop_checked_at(&self, spent: u64) {
        if self.tally.stop.is_some() && spent >= self.tally.next_stop_check.get() {
            self.tally
                .next_stop_check
                .set(spent.saturating_add(PARTS_BETWEEN_STOP_CHECKS));
        }
    }

    pub fn charge(&self, units: u64) {
        self.charge_parts(units.saturating_mul(PARTS_OF_A_UNIT));
    }

    pub fn refuse_further_work(&self) {
        if self.tally.charging.get() {
            self.tally
                .spent_parts
                .set(self.tally.spent_parts.get() | WORK_REFUSED);
        } else if let Some(instead) = self.charged_instead() {
            instead.refuse_further_work();
        }
    }

    #[must_use]
    pub fn reserve(&self, most_units: u64) -> u64 {
        if self.tally.stop.is_some() && self.stop_seen_now().is_some() {
            return 0;
        }
        let charging = self.tally.charging.get();
        if !charging && self.is_charging_instead() {
            return 0;
        }
        let spent = self.tally.spent_parts.get();
        let room = match self.allowed_parts_now() {
            Some(allowed) if charging => allowed.saturating_sub(spent),
            Some(_) | None => u64::MAX,
        };
        let units = (room / PARTS_OF_A_UNIT).min(most_units);
        let parts = units.saturating_mul(PARTS_OF_A_UNIT);
        self.tally
            .reserved_parts
            .set(self.tally.reserved_parts.get().saturating_add(parts));
        if charging {
            self.tally.spent_parts.set(spent.saturating_add(parts));
        }
        units
    }

    #[must_use]
    pub(crate) fn reserved(&self) -> ReservedWork<'_> {
        ReservedWork(&self.tally.reserved_parts)
    }

    pub fn release_reservation(&self) {
        if !self.tally.charging.get() && self.is_charging_instead() {
            return;
        }
        let unburned = self.tally.reserved_parts.replace(0);
        if self.tally.charging.get() {
            let spent = self.tally.spent_parts.get();
            let released = (spent & !WORK_REFUSED).saturating_sub(unburned);
            self.tally
                .spent_parts
                .set(released | (spent & WORK_REFUSED));
        }
    }

    fn drawn_from_the_reservation(&self, spent: u64) -> bool {
        let reserved = self.tally.reserved_parts.get();
        let Some(allowed) = self.allowed_parts_now() else {
            return false;
        };
        if spent.saturating_sub(reserved) > allowed {
            return false;
        }
        self.tally
            .reserved_parts
            .set(reserved.saturating_sub(spent.saturating_sub(allowed)));
        self.tally.spent_parts.set(allowed);
        true
    }

    pub fn charge_bytes(&self, work: ByteWork, bytes: u64) {
        self.charge_parts(work.parts_for_one_charge_of(bytes));
    }

    #[inline]
    pub fn charge_bytes_within_the_budget(
        &self,
        work: ByteWork,
        bytes: u64,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(work.parts_for_one_charge_of(bytes))
    }

    pub fn charge_pages_opened_from_the_spill_within_the_budget(
        &self,
        pages: u64,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(
            pages.saturating_mul(PARTS_FOR_A_PAGE_OPENED_FROM_THE_SPILL),
        )
    }

    pub fn charge_within_the_budget(&self, units: u64) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(units.saturating_mul(PARTS_OF_A_UNIT))
    }

    pub fn charge_setup(&self, setup: SetupWork) {
        self.charge_parts(setup.parts());
    }

    pub fn charge_setup_within_the_budget(&self, setup: SetupWork) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(setup.parts())
    }

    pub(crate) fn charge_probing_within_the_budget(
        &self,
        probed: &ProbedWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(probed.parts())
    }

    pub(crate) fn charge_candidates_within_the_budget(
        &self,
        candidates: CandidateWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(candidates.parts())
    }

    pub(crate) fn charge_entry_within_the_budget(
        &self,
        tested: EntryWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(tested.parts())
    }

    pub(crate) fn charge_expression_within_the_budget(
        &self,
        done: ExpressionWork,
    ) -> Result<(), InputError> {
        self.charge_parts_within_the_budget(done.parts())
    }

    #[inline]
    fn charge_parts_within_the_budget(&self, parts: u64) -> Result<(), InputError> {
        if !self.tally.charging.get() {
            if self.tally.redirected.get() {
                return self.charged_to_the_meter_instead_within_its_budget(parts);
            }
            return Ok(());
        }
        let spent = self.tally.spent_parts.get().saturating_add(parts);
        if spent > self.tally.checked_past.get() {
            return self.charged_at_a_check(spent);
        }
        self.tally.spent_parts.set(spent);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn charged_at_a_check(&self, spent: u64) -> Result<(), InputError> {
        if self.stop_seen_now().is_some() {
            return Err(InputError::WorkSpent);
        }
        self.stop_checked_at(spent);
        let charged = if self.spent_past_the_allowance(spent) && self.tally.stopping.get() {
            self.drawn_from_the_reservation_or_refused(spent)
        } else {
            self.tally.spent_parts.set(spent);
            Ok(())
        };
        self.check_past();
        charged
    }

    fn drawn_from_the_reservation_or_refused(&self, spent: u64) -> Result<(), InputError> {
        if self.drawn_from_the_reservation(spent) {
            return Ok(());
        }
        self.tally
            .spent_parts
            .set(self.tally.spent_parts.get() | WORK_REFUSED);
        Err(InputError::WorkSpent)
    }

    #[inline]
    fn spent_past_the_allowance(&self, spent: u64) -> bool {
        self.allowed_parts_now()
            .is_some_and(|allowed| spent > allowed)
    }

    fn charge_parts(&self, parts: u64) {
        if self.tally.charging.get() {
            if self.tally.set_aside_parts.get() > 0 {
                self.charge_leaving_what_is_set_aside(parts);
                return;
            }
            self.tally
                .spent_parts
                .set(self.tally.spent_parts.get().saturating_add(parts));
        } else if self.tally.redirected.get() {
            self.charged_to_the_meter_instead(parts);
        }
    }

    #[cold]
    #[inline(never)]
    fn charge_leaving_what_is_set_aside(&self, parts: u64) {
        let before = self.tally.spent_parts.get();
        let spent = before.saturating_add(parts);
        let allowed = self.allowed_parts_now().unwrap_or(u64::MAX);
        let into_what_is_set_aside = self.tally.stopping.get() && spent > allowed;
        self.tally.spent_parts.set(if into_what_is_set_aside {
            self.spent_in_parts().max(allowed) | WORK_REFUSED
        } else {
            spent
        });
    }

    #[cold]
    #[inline(never)]
    fn charged_to_the_meter_instead(&self, parts: u64) {
        if let Some(instead) = self.meter_charged_instead() {
            instead.charge_parts(parts);
        }
    }

    #[cold]
    #[inline(never)]
    fn charged_to_the_meter_instead_within_its_budget(&self, parts: u64) -> Result<(), InputError> {
        self.meter_charged_instead().map_or(Ok(()), |instead| {
            instead.charge_parts_within_the_budget(parts)
        })
    }

    #[inline]
    fn charged_instead(&self) -> Option<WorkMeter> {
        if !self.tally.redirected.get() {
            return None;
        }
        self.meter_charged_instead()
    }

    #[cold]
    #[inline(never)]
    fn meter_charged_instead(&self) -> Option<WorkMeter> {
        self.tally.charged_instead.borrow().clone()
    }

    #[inline]
    fn is_charging_instead(&self) -> bool {
        self.tally.redirected.get()
    }

    fn charges_reach(&self, tally: &Rc<Tally>) -> bool {
        let mut charged = Some(self.clone());
        while let Some(meter) = charged {
            if Rc::ptr_eq(&meter.tally, tally) {
                return true;
            }
            charged = if meter.tally.charging.get() {
                None
            } else {
                meter.charged_instead()
            };
        }
        false
    }

    pub fn charging_instead_while<T>(&self, instead: &Self, work: impl FnOnce() -> T) -> T {
        if instead.charges_reach(&self.tally) {
            return work();
        }
        let _restored = ChargingRestored::after(&self.tally, Some(instead.clone()));
        work()
    }

    pub fn unstopped_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let was_stopping = self.tally.stopping.replace(false);
        self.check_past();
        let done = work();
        self.tally.stopping.set(was_stopping);
        self.check_past();
        done
    }

    pub fn reading_paid_bytes_while<T>(&self, bytes: u64, work: impl FnOnce() -> T) -> T {
        if !self.tally.charging.get()
            && let Some(instead) = self.charged_instead()
        {
            return instead.reading_paid_bytes_while(bytes, work);
        }
        let spent = self.tally.spent_parts.get();
        if self.tally.charging.get() && spent & WORK_REFUSED == 0 {
            let paid = ByteWork::Read.parts_for_one_charge_of(bytes);
            self.tally.spent_parts.set(spent.saturating_sub(paid));
        }
        work()
    }

    #[must_use]
    pub fn charging(&self) -> bool {
        self.tally.charging.get()
    }

    pub fn uncharged_while<T>(&self, work: impl FnOnce() -> T) -> T {
        let _restored = ChargingRestored::after(&self.tally, None);
        work()
    }

    #[must_use]
    pub fn spent(&self) -> u64 {
        self.spent_in_parts() / PARTS_OF_A_UNIT
    }

    #[must_use]
    pub fn left(&self) -> Option<u64> {
        self.allowed_parts_now()
            .map(|allowed| (allowed / PARTS_OF_A_UNIT).saturating_sub(self.spent()))
    }

    #[must_use]
    #[inline]
    pub fn ran_out(&self) -> bool {
        (self.tally.redirected.get()
            || self.tally.spent_parts.get() >= self.tally.checked_past.get())
            && self.ran_out_at_a_check()
    }

    #[cold]
    #[inline(never)]
    fn ran_out_at_a_check(&self) -> bool {
        if !self.tally.charging.get()
            && let Some(instead) = self.charged_instead()
        {
            return instead.ran_out();
        }
        if self.stop_seen_now().is_some() {
            return true;
        }
        let spent = self.tally.spent_parts.get();
        self.stop_checked_at(spent);
        self.check_past();
        self.past_the_allowance_while_stopping()
    }

    fn past_the_allowance_while_stopping(&self) -> bool {
        self.tally.charging.get()
            && self.tally.stopping.get()
            && self.spent_past_the_allowance(self.tally.spent_parts.get())
    }

    fn refused_before_any_stop(&self) -> bool {
        self.tally.spent_parts.get() & WORK_REFUSED != 0 || self.past_the_allowance_while_stopping()
    }
}

struct ChargingRestored<'t> {
    tally: &'t Tally,
    was_charging: bool,
    was_instead: Option<(Option<WorkMeter>, u64)>,
}

impl<'t> ChargingRestored<'t> {
    fn after(tally: &'t Tally, instead: Option<WorkMeter>) -> Self {
        let was_charging = tally.charging.replace(false);
        let was_instead = if instead.is_none() && !tally.redirected.get() {
            None
        } else {
            let was_checked_past = tally.checked_past.get();
            if instead.is_some() {
                tally.checked_past.set(0);
            }
            tally.redirected.set(instead.is_some());
            Some((tally.charged_instead.replace(instead), was_checked_past))
        };
        Self {
            tally,
            was_charging,
            was_instead,
        }
    }
}

impl Drop for ChargingRestored<'_> {
    fn drop(&mut self) {
        if let Some((was_instead, was_checked_past)) = self.was_instead.take() {
            self.tally.redirected.set(was_instead.is_some());
            *self.tally.charged_instead.borrow_mut() = was_instead;
            self.tally.checked_past.set(was_checked_past);
        }
        self.tally.charging.set(self.was_charging);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ByteWork, PARTS_OF_A_UNIT, WORK_BETWEEN_STOP_CHECKS, WorkMeter, parts_for_a_miss_of,
    };
    use debar_platform::input::InputError;

    use crate::scan_stop::{ScanStop, StopReason};

    fn charged_until_refused(work: &WorkMeter, most_bytes: u64) -> u64 {
        let mut charged = 0;
        while charged < most_bytes
            && work
                .charge_bytes_within_the_budget(ByteWork::Read, 1024)
                .is_ok()
        {
            charged = charged.saturating_add(1024);
        }
        charged
    }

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

    #[test]
    fn a_requested_stop_refuses_work_within_the_work_between_stop_checks() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(None, Some(stop.clone()));
        assert_eq!(charged_until_refused(&work, 10 << 20), 10 << 20);

        stop.request(StopReason::ShuttingDown);
        let charged_after_the_request = charged_until_refused(&work, u64::MAX);

        assert!(charged_after_the_request <= (WORK_BETWEEN_STOP_CHECKS + 1) * 1024);
        assert_eq!(work.stopped_for(), Some(StopReason::ShuttingDown));
        assert!(work.ran_out());
        assert_eq!(work.reserve(10), 0);
        assert!(matches!(
            work.charge_bytes_within_the_budget(ByteWork::Read, 1),
            Err(InputError::WorkSpent)
        ));
    }

    #[test]
    fn a_stop_ends_work_that_the_budget_leaves_unstopped() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(1), Some(stop.clone()));
        stop.request(StopReason::ScanWallTime);

        let charged = work.unstopped_while(|| charged_until_refused(&work, u64::MAX));

        assert!(charged <= (WORK_BETWEEN_STOP_CHECKS + 1) * 1024);
        assert_eq!(work.stopped_for(), Some(StopReason::ScanWallTime));
    }

    #[test]
    fn a_stop_seen_elsewhere_after_the_budget_is_spent_leaves_the_budget_as_what_ended_the_work() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(1), Some(stop.clone()));
        assert!(
            work.charge_bytes_within_the_budget(ByteWork::Decoded, 2 * 256)
                .is_err()
        );
        stop.request(StopReason::ShuttingDown);
        let elsewhere = WorkMeter::stopped_by(None, Some(stop));

        work.stopped_as(&elsewhere);

        assert_eq!(work.stopped_for(), None);
        assert!(work.ran_out());
    }

    #[test]
    fn a_stop_seen_elsewhere_before_the_budget_is_spent_ends_the_work_as_a_stop() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(100), Some(stop.clone()));
        stop.request(StopReason::ShuttingDown);
        let elsewhere = WorkMeter::stopped_by(None, Some(stop));

        work.stopped_as(&elsewhere);

        assert_eq!(work.stopped_for(), Some(StopReason::ShuttingDown));
        assert!(work.ran_out());
    }

    #[test]
    fn a_stop_asked_for_before_the_work_starts_refuses_it_at_once() {
        let stop = ScanStop::new();
        stop.request(StopReason::ShuttingDown);
        let work = WorkMeter::stopped_by(None, Some(stop));

        assert!(work.ran_out());
        assert_eq!(work.reserve(1), 0);
        assert_eq!(work.spent(), 0);
    }

    #[test]
    fn a_stop_never_asked_for_charges_and_refuses_exactly_as_no_stop() {
        for allowed in [None, Some(0), Some(1), Some(5_000), Some(9_000)] {
            let plain = WorkMeter::stopped_by(allowed, None);
            let stoppable = WorkMeter::stopped_by(allowed, Some(ScanStop::new()));
            for step in 0..20_000_u64 {
                let bytes = (step * 7919) % 3000;
                let (plain_charged, stoppable_charged) = if step % 5 == 0 {
                    (
                        plain.reserve(step % 17) > 0 && plain.reserved().burn(PARTS_OF_A_UNIT),
                        stoppable.reserve(step % 17) > 0
                            && stoppable.reserved().burn(PARTS_OF_A_UNIT),
                    )
                } else if step % 7 == 0 {
                    plain.release_reservation();
                    stoppable.release_reservation();
                    (true, true)
                } else if step % 11 == 0 {
                    (
                        plain.unstopped_while(|| {
                            plain
                                .charge_bytes_within_the_budget(ByteWork::Digested, bytes)
                                .is_ok()
                        }),
                        stoppable.unstopped_while(|| {
                            stoppable
                                .charge_bytes_within_the_budget(ByteWork::Digested, bytes)
                                .is_ok()
                        }),
                    )
                } else {
                    (
                        plain
                            .charge_bytes_within_the_budget(ByteWork::Decoded, bytes)
                            .is_ok(),
                        stoppable
                            .charge_bytes_within_the_budget(ByteWork::Decoded, bytes)
                            .is_ok(),
                    )
                };
                assert_eq!(plain_charged, stoppable_charged, "{allowed:?} at {step}");
                assert_eq!(plain.spent(), stoppable.spent(), "{allowed:?} at {step}");
                assert_eq!(
                    plain.ran_out(),
                    stoppable.ran_out(),
                    "{allowed:?} at {step}"
                );
            }
            assert_eq!(stoppable.stopped_for(), None);
        }
    }

    #[test]
    fn work_charged_instead_goes_to_the_other_meter_and_stops_on_its_allowance() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1);
        let refused = captured.charging_instead_while(&reader, || {
            assert!(
                captured
                    .charge_bytes_within_the_budget(ByteWork::Decoded, 256)
                    .is_ok()
            );
            captured.charge_bytes_within_the_budget(ByteWork::Decoded, 512)
        });
        assert!(matches!(refused, Err(InputError::WorkSpent)));
        assert_eq!(captured.spent(), 0);
        assert!(reader.ran_out());
        assert!(!captured.ran_out());
        captured.charge(1);
        assert_eq!(captured.spent(), 1);
        assert_eq!(reader.spent(), 1);
    }

    #[test]
    fn a_meter_charging_another_sees_that_meter_run_out_even_while_unstopped() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1);
        captured.charging_instead_while(&reader, || {
            let refused = captured.charge_bytes_within_the_budget(ByteWork::Decoded, 1_024);
            assert!(matches!(refused, Err(InputError::WorkSpent)));
            assert!(captured.ran_out());
            captured.unstopped_while(|| assert!(captured.ran_out()));
            assert!(captured.ran_out());
        });
    }

    #[test]
    fn no_fuel_is_reserved_or_released_while_charging_another_meter() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1_000);
        assert_eq!(captured.reserve(10), 10);
        captured.charging_instead_while(&reader, || {
            assert_eq!(captured.reserve(10), 0);
            captured.release_reservation();
        });
        assert_eq!(captured.spent(), 10);
        assert_eq!(reader.spent(), 0);
        captured.release_reservation();
        assert_eq!(captured.spent(), 0);
    }

    #[test]
    fn paid_bytes_are_credited_to_the_meter_charged_instead() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1_000);
        captured.charge(5);
        reader.charge(5);
        captured.charging_instead_while(&reader, || {
            captured.charge_bytes(ByteWork::Read, 2048);
            assert!(reader.spent() > 5);
            captured.reading_paid_bytes_while(2048, || {});
        });
        assert_eq!(captured.spent(), 5);
        assert_eq!(reader.spent(), 5);
    }

    #[test]
    fn a_redirection_ends_even_when_its_work_unwinds() {
        let captured = WorkMeter::allowing(1_000);
        let reader = WorkMeter::allowing(1_000);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            captured.charging_instead_while(&reader, || panic!("work ended early"));
        }));
        assert!(unwound.is_err());
        captured.charge(1);
        assert_eq!(captured.spent(), 1);
        assert_eq!(reader.spent(), 0);
    }

    #[test]
    fn work_done_while_uncharged_is_not_charged_and_never_runs_out() {
        let work = WorkMeter::allowing(10);
        work.charge(11);
        let shared = work.clone();

        let ran_out_while_uncharged = work.uncharged_while(|| {
            shared.charge(100);
            shared.ran_out()
        });

        assert!(!ran_out_while_uncharged);
        assert_eq!(work.spent(), 11);
        assert!(work.ran_out());
    }

    #[test]
    fn bytes_are_charged_in_fractions_of_a_unit_that_add_up() {
        let work = WorkMeter::allowing(40);
        work.charge_bytes(ByteWork::Read, 8 * 1024);
        work.charge_bytes(ByteWork::Decoded, 8 * 256);
        work.charge_bytes(ByteWork::Digested, 8 * 256 - 1);
        work.charge_bytes(ByteWork::ConvertedAgain, 4 * 2);

        assert_eq!(work.spent(), 27);
        assert!(!work.ran_out());
    }

    #[test]
    fn a_read_of_few_bytes_is_charged_more_than_four_units_and_other_work_by_the_byte() {
        let work = WorkMeter::allowing(1_000);
        for _ in 0..100 {
            assert!(
                work.charge_bytes_within_the_budget(ByteWork::Read, 1)
                    .is_ok()
            );
        }
        work.charge_bytes(ByteWork::Read, 0);
        for _ in 0..1024 {
            work.charge_bytes(ByteWork::Decoded, 1);
        }

        assert_eq!(work.spent(), 433);
    }

    #[test]
    fn work_done_while_unstopped_is_charged_but_never_refused() {
        let work = WorkMeter::allowing(1);
        let shared = work.clone();
        let refused = work.charge_bytes_within_the_budget(ByteWork::Digested, 512);

        let while_unstopped = work
            .unstopped_while(|| shared.charge_bytes_within_the_budget(ByteWork::Digested, 1024));

        assert!(matches!(refused, Err(InputError::WorkSpent)));
        assert!(while_unstopped.is_ok());
        assert_eq!(work.spent(), 4);
        assert!(work.ran_out());
    }

    #[test]
    fn work_past_the_budget_stops_with_the_work_spent() {
        let work = WorkMeter::allowing(5);

        assert!(
            work.charge_bytes_within_the_budget(ByteWork::Decoded, 5 * 256)
                .is_ok()
        );
        assert!(matches!(
            work.charge_bytes_within_the_budget(ByteWork::Decoded, 1),
            Err(InputError::WorkSpent)
        ));
    }

    #[test]
    fn work_refused_past_the_budget_is_not_charged_and_refuses_all_work_after_it() {
        let work = WorkMeter::allowing(2);

        let refused = work.charge_bytes_within_the_budget(ByteWork::Digested, 768);
        let after_it = work.charge_bytes_within_the_budget(ByteWork::Read, 1);

        assert!(matches!(refused, Err(InputError::WorkSpent)));
        assert!(matches!(after_it, Err(InputError::WorkSpent)));
        assert_eq!(work.spent(), 0);
        assert!(work.ran_out());
    }

    #[test]
    fn work_set_aside_is_left_once_all_beside_it_is_spent() {
        let charges: [fn(&WorkMeter, u64); 4] = [
            |work, units| work.charge(units),
            |work, units| drop(work.charge_within_the_budget(units)),
            |work, units| drop((0..units).try_for_each(|_| work.charge_within_the_budget(1))),
            |work, _| work.refuse_further_work(),
        ];
        for charge in charges {
            let work = WorkMeter::allowing(1_000);
            let set_aside = work.set_aside(300).unwrap();
            assert_eq!(work.left(), Some(700));
            assert!(!set_aside.is_all_that_is_left());

            charge(&work, 10_000);

            assert!(work.ran_out());
            assert!(set_aside.is_all_that_is_left());
            drop(set_aside);
            assert!(!work.ran_out());
            assert!(work.left().is_some_and(|left| left >= 300));
            assert!(work.charge_within_the_budget(300).is_ok());
            assert!(work.charge_within_the_budget(1_000).is_err());
            assert!(work.ran_out());
        }
    }

    #[test]
    fn work_set_aside_inside_another_leaves_the_others() {
        let work = WorkMeter::allowing(1_000);
        let outer = work.set_aside(400).unwrap();
        let inner = work.set_aside(5_000).unwrap();
        assert_eq!(work.left(), Some(0));
        work.charge(50);
        assert!(inner.is_all_that_is_left());
        drop(inner);
        assert_eq!(work.left(), Some(600));
        assert!(!work.ran_out());

        work.charge(601);

        assert!(work.ran_out());
        assert!(work.set_aside(1).is_none());
        assert!(outer.is_all_that_is_left());
        drop(outer);
        assert_eq!(work.left(), Some(400));
    }

    #[test]
    fn work_set_aside_is_not_taken_up_once_the_scan_was_asked_to_stop() {
        let stop = ScanStop::new();
        let work = WorkMeter::stopped_by(Some(1_000), Some(stop.clone()));
        let set_aside = work.set_aside(400).unwrap();
        stop.request(StopReason::ShuttingDown);
        assert!(work.charge_within_the_budget(601).is_err());

        assert!(!set_aside.is_all_that_is_left());
        drop(set_aside);

        assert!(work.ran_out());
    }

    #[test]
    fn work_without_an_allowance_needs_none_set_aside() {
        assert!(WorkMeter::unlimited().set_aside(1).is_none());
    }
}
