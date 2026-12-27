use super::instructions::each;
use crate::digests::DigestNeed;

const INSTRUCTIONS_FOR_AN_IMPORT_LISTED: u64 = 500;
const INSTRUCTIONS_FOR_A_LIBRARY_NAME_BYTE: u64 = 11;
const INSTRUCTIONS_FOR_AN_IMPORT_WINDOW: u64 = 400;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE: u64 = 10;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_AN_MD5: u64 = 12;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_A_SHA1: u64 = 25;
const INSTRUCTIONS_FOR_AN_IMPORT_TEXT_BYTE_IN_A_SHA256: u64 = 45;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportWork {
    Listed,
    LibraryName { bytes: usize },
    WindowFilled,
    Text { bytes: usize, digests: DigestNeed },
}

impl ImportWork {
    pub(super) fn instructions(self) -> u64 {
        match self {
            Self::Listed => INSTRUCTIONS_FOR_AN_IMPORT_LISTED,
            Self::LibraryName { bytes } => each(bytes, INSTRUCTIONS_FOR_A_LIBRARY_NAME_BYTE),
            Self::WindowFilled => INSTRUCTIONS_FOR_AN_IMPORT_WINDOW,
            Self::Text { bytes, digests } => {
                each(bytes, instructions_for_an_import_text_byte(digests))
            }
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
