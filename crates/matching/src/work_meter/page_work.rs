use super::instructions::each;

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
const INSTRUCTIONS_FOR_A_SCRIPT_TOKEN_LOOKED_UP: u64 = 90;
const INSTRUCTIONS_FOR_A_SCRIPT_BLOCK_PASSED: u64 = 60;
const INSTRUCTIONS_FOR_A_SCRIPT_TEXT_BYTE_STORED: u64 = 4;
const INSTRUCTIONS_FOR_A_MEMBER_NAME_READ: u64 = 250;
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
    ScriptTokenLookedUp,
    ScriptBlockPassed,
    ScriptTextByteStored,
    MemberNameRead,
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
        let of_one = match self {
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
            Self::ScriptTokenLookedUp => INSTRUCTIONS_FOR_A_SCRIPT_TOKEN_LOOKED_UP,
            Self::ScriptBlockPassed => INSTRUCTIONS_FOR_A_SCRIPT_BLOCK_PASSED,
            Self::ScriptTextByteStored => INSTRUCTIONS_FOR_A_SCRIPT_TEXT_BYTE_STORED,
            Self::MemberNameRead => INSTRUCTIONS_FOR_A_MEMBER_NAME_READ,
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
        };
        each(count, of_one)
    }
}
