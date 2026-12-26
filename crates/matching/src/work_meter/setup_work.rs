use super::instructions::{all_of, as_count, each, parts_for_instructions};
use super::lzfse_work::LzfseWork;
use super::picture_work::PictureCounts;
use crate::digests::DigestNeed;

const INSTRUCTIONS_FOR_AN_INFLATED_BLOCK: u64 = 20_000;
const INSTRUCTIONS_FOR_A_STEP_TO_THE_END_OF_BLOCK_CODE: u64 = 60;
const INSTRUCTIONS_FOR_A_DEFLATE_BLOCK: u64 = 610;
const INSTRUCTIONS_FOR_AN_LZX_BLOCK: u64 = INSTRUCTIONS_FOR_A_DEFLATE_BLOCK;
const INSTRUCTIONS_FOR_A_QUANTUM_BLOCK: u64 = 150;
const INSTRUCTIONS_FOR_A_BYTE_PASSED_OVER_AFTER_A_QUANTUM_FRAME: u64 = 80;
const INSTRUCTIONS_FOR_A_QUANTUM_MODEL_SYMBOL_HALVED: u64 = 10;
const INSTRUCTIONS_FOR_TWO_QUANTUM_MODEL_SYMBOLS_ORDERED: u64 = 10;
const INSTRUCTIONS_FOR_A_RAR_BLOCK: u64 = INSTRUCTIONS_FOR_A_DEFLATE_BLOCK;
const INSTRUCTIONS_FOR_A_RAR_COMMENT: u64 = 5_000;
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
const INSTRUCTIONS_FOR_A_DOCUMENT_OBJECT_READ: u64 = 1_500;
const INSTRUCTIONS_FOR_A_DOCUMENT_BYTE_EXAMINED: u64 = 50;
const INSTRUCTIONS_FOR_A_DOCUMENT_SEARCH: u64 = 600;
const INSTRUCTIONS_FOR_AN_XZ_STREAM: u64 = 8_000;
const INSTRUCTIONS_FOR_AN_XZ_BLOCK: u64 = 6_200;
const INSTRUCTIONS_FOR_AN_LZMA2_CHUNK: u64 = 6_000;
const INSTRUCTIONS_FOR_AN_LZMA2_DECODER: u64 = 770;
const INSTRUCTIONS_FOR_AN_LZMA_MODEL: u64 = 3_900;
const INSTRUCTIONS_FOR_AN_LZMA_LITERAL_CODER: u64 = 134;
const INSTRUCTIONS_FOR_A_FOLDER_OF_NOTHING: u64 = 2_000;
const INSTRUCTIONS_FOR_A_STREAM_OF_NOTHING: u64 = 400;
const INSTRUCTIONS_FOR_A_PPMD_MODEL: u64 = 70_000;
const INSTRUCTIONS_FOR_A_CIPHER_KEYED: u64 = 5_000;
const INSTRUCTIONS_FOR_A_BYTE_CIPHERED: u64 = 20;
const INSTRUCTIONS_FOR_A_PDF_FILTER_STARTED: u64 = 48_000;
const INSTRUCTIONS_FOR_A_PREDICTED_ROW: u64 = 60;
const INSTRUCTIONS_FOR_A_PREDICTED_BYTE: u64 = 16;
const INSTRUCTIONS_FOR_A_REPEATED_RUN: u64 = 60;
const INSTRUCTIONS_FOR_A_CHARACTER_OF_ENCODED_TEXT_READ: u64 = 50;
const INSTRUCTIONS_FOR_A_LINK_CHECKED: u64 = 22_000;
const INSTRUCTIONS_FOR_A_LINK_EXPRESSION_TRIED: u64 = 4_500;
const INSTRUCTIONS_FOR_A_LINK_BYTE_CLEANED: u64 = 20;
const INSTRUCTIONS_FOR_A_LINK_BYTE_SEARCHED: u64 = 14;
const INSTRUCTIONS_FOR_A_LINK_BYTE_DIGESTED: u64 = 30;
const INSTRUCTIONS_FOR_A_LINK_RULE_READ: u64 = 1_400;
const INSTRUCTIONS_FOR_A_TEXT_BYTE_NORMALISED: u64 = 24;
const INSTRUCTIONS_FOR_A_TEXT_CONVERTED: u64 = 1_500;
const INSTRUCTIONS_FOR_AN_ASCII_BYTE_CONVERTED: u64 = 2;
const INSTRUCTIONS_FOR_ANOTHER_BYTE_CONVERTED: u64 = 160;
const INSTRUCTIONS_FOR_A_SOURCE_BYTE_NORMALISED: u64 = 30;
const INSTRUCTIONS_FOR_AN_EXECUTABLE_IMPORT: u64 = 500;
const INSTRUCTIONS_FOR_AN_IMPORT_WINDOW: u64 = 400;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE: u64 = 10;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_AN_MD5: u64 = 12;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_A_SHA1: u64 = 25;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_A_SHA256: u64 = 45;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupWork {
    InflatedBlock,
    EndOfBlockLookedFor {
        steps: usize,
    },
    DeflateBlock,
    LzxBlock,
    QuantumBlock,
    BytePassedOverAfterAQuantumFrame,
    QuantumModelShrunk {
        symbols: usize,
        sorted: bool,
    },
    RarBlock,
    RarComment,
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
    DocumentWalk {
        objects_read: u64,
        bytes_examined: u64,
        searches: u64,
    },
    XzStream,
    XzBlock,
    Lzma2Chunk,
    Lzma2Decoder,
    LzmaModel {
        literal_coders: u64,
    },
    Lzfse(LzfseWork),
    PpmdModel,
    FolderOfNothing {
        streams: u64,
    },
    PictureFingerprint(PictureCounts),
    CipherKeyed,
    Ciphered {
        bytes: u64,
    },
    PdfFilterStarted,
    PredictionsUndone {
        rows: usize,
        bytes: usize,
    },
    RunsRepeated {
        runs: usize,
    },
    EncodedTextRead {
        characters: u64,
    },
    TextNormalised {
        bytes: u64,
    },
    ExecutableImport,
    ImportWindowFilled,
    ImportText {
        bytes: usize,
        digests: DigestNeed,
    },
    PageSteps {
        instructions: u64,
    },
    TextConverted {
        ascii: usize,
        others: usize,
    },
    SourceNormalised {
        bytes: usize,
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

impl SetupWork {
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(self.instructions())
    }

    fn instructions(self) -> u64 {
        match self {
            Self::InflatedBlock => INSTRUCTIONS_FOR_AN_INFLATED_BLOCK,
            Self::EndOfBlockLookedFor { steps } => {
                each(steps, INSTRUCTIONS_FOR_A_STEP_TO_THE_END_OF_BLOCK_CODE)
            }
            Self::DeflateBlock => INSTRUCTIONS_FOR_A_DEFLATE_BLOCK,
            Self::LzxBlock => INSTRUCTIONS_FOR_AN_LZX_BLOCK,
            Self::QuantumBlock => INSTRUCTIONS_FOR_A_QUANTUM_BLOCK,
            Self::BytePassedOverAfterAQuantumFrame => {
                INSTRUCTIONS_FOR_A_BYTE_PASSED_OVER_AFTER_A_QUANTUM_FRAME
            }
            Self::QuantumModelShrunk { symbols, sorted } => {
                instructions_to_shrink_a_quantum_model(as_count(symbols), sorted)
            }
            Self::RarBlock => INSTRUCTIONS_FOR_A_RAR_BLOCK,
            Self::RarComment => INSTRUCTIONS_FOR_A_RAR_COMMENT,
            Self::DeflateLookupTables { lengths } => {
                each(lengths, INSTRUCTIONS_FOR_A_DEFLATE_LOOKUP_LENGTH)
            }
            Self::DeflateSymbols { symbols } => each(symbols, INSTRUCTIONS_FOR_A_DEFLATE_SYMBOL),
            Self::DeflateHeaderRead { bits } => {
                each(bits, INSTRUCTIONS_FOR_A_DEFLATE_HEADER_BIT_READ)
            }
            Self::CanonicalCodeTable { lengths } => {
                each(lengths, INSTRUCTIONS_FOR_A_CANONICAL_CODE_LENGTH)
            }
            Self::CodeLookupTable { lengths, entries } => {
                each(lengths, INSTRUCTIONS_FOR_A_CODE_LOOKUP_LENGTH)
                    .saturating_add(each(entries, INSTRUCTIONS_FOR_A_CODE_LOOKUP_ENTRY))
            }
            Self::PrefixCache { prefixes } => each(prefixes, INSTRUCTIONS_FOR_A_CACHED_PREFIX),
            Self::Rar15Step => INSTRUCTIONS_FOR_A_RAR15_STEP,
            Self::TextConverted { ascii, others } => {
                each(ascii, INSTRUCTIONS_FOR_AN_ASCII_BYTE_CONVERTED)
                    .saturating_add(INSTRUCTIONS_FOR_A_TEXT_CONVERTED)
                    .saturating_add(each(others, INSTRUCTIONS_FOR_ANOTHER_BYTE_CONVERTED))
            }
            Self::SourceNormalised { bytes } => {
                each(bytes, INSTRUCTIONS_FOR_A_SOURCE_BYTE_NORMALISED)
            }
            Self::Bzip2Block => INSTRUCTIONS_FOR_A_BZIP2_BLOCK,
            Self::CompressedMember => INSTRUCTIONS_FOR_A_COMPRESSED_MEMBER,
            Self::ContentOutput => INSTRUCTIONS_FOR_A_CONTENT_OUTPUT,
            Self::ObjectTakenUp => INSTRUCTIONS_FOR_AN_OBJECT_TAKEN_UP,
            Self::ViewTakenUp => INSTRUCTIONS_FOR_A_VIEW_TAKEN_UP,
            Self::EmbeddedFindChecked => INSTRUCTIONS_FOR_AN_EMBEDDED_FIND_CHECKED,
            Self::DocumentWalk {
                objects_read,
                bytes_examined,
                searches,
            } => all_of(&[
                (objects_read, INSTRUCTIONS_FOR_A_DOCUMENT_OBJECT_READ),
                (bytes_examined, INSTRUCTIONS_FOR_A_DOCUMENT_BYTE_EXAMINED),
                (searches, INSTRUCTIONS_FOR_A_DOCUMENT_SEARCH),
            ]),
            Self::XzStream => INSTRUCTIONS_FOR_AN_XZ_STREAM,
            Self::XzBlock => INSTRUCTIONS_FOR_AN_XZ_BLOCK,
            Self::Lzma2Chunk => INSTRUCTIONS_FOR_AN_LZMA2_CHUNK,
            Self::Lzma2Decoder => INSTRUCTIONS_FOR_AN_LZMA2_DECODER,
            Self::LzmaModel { literal_coders } => literal_coders
                .saturating_mul(INSTRUCTIONS_FOR_AN_LZMA_LITERAL_CODER)
                .saturating_add(INSTRUCTIONS_FOR_AN_LZMA_MODEL),
            Self::FolderOfNothing { streams } => INSTRUCTIONS_FOR_A_FOLDER_OF_NOTHING
                .saturating_add(streams.saturating_mul(INSTRUCTIONS_FOR_A_STREAM_OF_NOTHING)),
            Self::PpmdModel => INSTRUCTIONS_FOR_A_PPMD_MODEL,
            Self::Lzfse(lzfse) => lzfse.instructions(),
            Self::PictureFingerprint(counts) => counts.instructions(),
            Self::CipherKeyed => INSTRUCTIONS_FOR_A_CIPHER_KEYED,
            Self::Ciphered { bytes } => bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_CIPHERED),
            Self::PdfFilterStarted => INSTRUCTIONS_FOR_A_PDF_FILTER_STARTED,
            Self::PredictionsUndone { rows, bytes } => each(rows, INSTRUCTIONS_FOR_A_PREDICTED_ROW)
                .saturating_add(each(bytes, INSTRUCTIONS_FOR_A_PREDICTED_BYTE)),
            Self::RunsRepeated { runs } => each(runs, INSTRUCTIONS_FOR_A_REPEATED_RUN),
            Self::EncodedTextRead { characters } => {
                characters.saturating_mul(INSTRUCTIONS_FOR_A_CHARACTER_OF_ENCODED_TEXT_READ)
            }
            Self::TextNormalised { bytes } => {
                bytes.saturating_mul(INSTRUCTIONS_FOR_A_TEXT_BYTE_NORMALISED)
            }
            Self::ExecutableImport => INSTRUCTIONS_FOR_AN_EXECUTABLE_IMPORT,
            Self::ImportWindowFilled => INSTRUCTIONS_FOR_AN_IMPORT_WINDOW,
            Self::ImportText { bytes, digests } => {
                each(bytes, instructions_for_an_import_text_byte(digests))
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
            } => all_of(&[
                (bytes_cleaned, INSTRUCTIONS_FOR_A_LINK_BYTE_CLEANED),
                (expressions_tried, INSTRUCTIONS_FOR_A_LINK_EXPRESSION_TRIED),
                (bytes_searched, INSTRUCTIONS_FOR_A_LINK_BYTE_SEARCHED),
                (bytes_digested, INSTRUCTIONS_FOR_A_LINK_BYTE_DIGESTED),
                (1, INSTRUCTIONS_FOR_A_LINK_CHECKED),
            ]),
        }
    }
}

fn instructions_for_an_import_text_byte(digests: DigestNeed) -> u64 {
    [
        (digests.md5, INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_AN_MD5),
        (digests.sha1, INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_A_SHA1),
        (
            digests.sha256,
            INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_A_SHA256,
        ),
    ]
    .into_iter()
    .filter_map(|(taken, instructions)| taken.then_some(instructions))
    .fold(INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE, u64::saturating_add)
}

const fn instructions_to_shrink_a_quantum_model(symbols: u64, sorted: bool) -> u64 {
    if sorted {
        symbols
            .saturating_mul(symbols)
            .saturating_mul(INSTRUCTIONS_FOR_TWO_QUANTUM_MODEL_SYMBOLS_ORDERED)
            >> 1
    } else {
        symbols.saturating_mul(INSTRUCTIONS_FOR_A_QUANTUM_MODEL_SYMBOL_HALVED)
    }
}
