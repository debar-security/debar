use super::instructions::{as_count, parts_for_instructions};

const INSTRUCTIONS_FOR_A_FIELD_READ: u64 = 90;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_FIELD: u64 = 2;
const INSTRUCTIONS_FOR_A_FLAG_LOOKED_UP: u64 = 12;
const INSTRUCTIONS_FOR_A_NAME_READ: u64 = 90;
const INSTRUCTIONS_FOR_A_CHARACTER_OF_A_NAME: u64 = 14;
const INSTRUCTIONS_FOR_A_FOLDER_READ: u64 = 900;
const INSTRUCTIONS_FOR_A_CODER_READ: u64 = 400;
const INSTRUCTIONS_FOR_A_FOLDER_WALKED: u64 = 14;
const INSTRUCTIONS_FOR_A_STREAM_WALKED: u64 = 24;
const INSTRUCTIONS_FOR_A_FILE_WALKED: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevenZipHeaderWork {
    FieldRead { bytes: u64 },
    FlagsLookedUp { flags: u32 },
    NameRead { characters: usize },
    FolderRead,
    CoderRead,
    FoldersWalked { folders: usize },
    StreamsWalked { streams: u32 },
    FileWalked,
}

impl SevenZipHeaderWork {
    #[inline]
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(self.instructions())
    }

    #[inline]
    fn instructions(self) -> u64 {
        match self {
            Self::FieldRead { bytes } => bytes
                .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_FIELD)
                .saturating_add(INSTRUCTIONS_FOR_A_FIELD_READ),
            Self::FlagsLookedUp { flags } => {
                u64::from(flags).saturating_mul(INSTRUCTIONS_FOR_A_FLAG_LOOKED_UP)
            }
            Self::NameRead { characters } => as_count(characters)
                .saturating_mul(INSTRUCTIONS_FOR_A_CHARACTER_OF_A_NAME)
                .saturating_add(INSTRUCTIONS_FOR_A_NAME_READ),
            Self::FolderRead => INSTRUCTIONS_FOR_A_FOLDER_READ,
            Self::CoderRead => INSTRUCTIONS_FOR_A_CODER_READ,
            Self::FoldersWalked { folders } => {
                as_count(folders).saturating_mul(INSTRUCTIONS_FOR_A_FOLDER_WALKED)
            }
            Self::StreamsWalked { streams } => {
                u64::from(streams).saturating_mul(INSTRUCTIONS_FOR_A_STREAM_WALKED)
            }
            Self::FileWalked => INSTRUCTIONS_FOR_A_FILE_WALKED,
        }
    }
}
