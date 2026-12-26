use super::instructions::{as_count, parts_for_instructions};

const INSTRUCTIONS_FOR_A_FIELD_READ: u64 = 90;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_FIELD: u64 = 2;
const INSTRUCTIONS_FOR_A_FLAG_LOOKED_UP: u64 = 12;
const INSTRUCTIONS_FOR_A_BYTE_OF_FLAGS_COUNTED: u64 = 10;
const INSTRUCTIONS_FOR_A_NAME_READ: u64 = 90;
const INSTRUCTIONS_FOR_A_CHARACTER_OF_A_NAME: u64 = 14;
const INSTRUCTIONS_FOR_A_FOLDER_READ: u64 = 900;
const INSTRUCTIONS_FOR_A_CODER_READ: u64 = 400;
const INSTRUCTIONS_FOR_A_WALK_BEGUN: u64 = 60;
const INSTRUCTIONS_FOR_A_FOLDER_WALKED: u64 = 14;
const INSTRUCTIONS_FOR_A_STREAM_WALKED: u64 = 24;
const INSTRUCTIONS_FOR_A_FILE_WALKED: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevenZipHeaderWork {
    FieldRead { bytes: u64 },
    FlagsLookedUp { flags: u32 },
    FlagsCounted { bytes: usize },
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
            Self::FlagsCounted { bytes } => {
                as_count(bytes).saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_FLAGS_COUNTED)
            }
            Self::NameRead { characters } => as_count(characters)
                .saturating_mul(INSTRUCTIONS_FOR_A_CHARACTER_OF_A_NAME)
                .saturating_add(INSTRUCTIONS_FOR_A_NAME_READ),
            Self::FolderRead => INSTRUCTIONS_FOR_A_FOLDER_READ,
            Self::CoderRead => INSTRUCTIONS_FOR_A_CODER_READ,
            Self::FoldersWalked { folders } => as_count(folders)
                .saturating_mul(INSTRUCTIONS_FOR_A_FOLDER_WALKED)
                .saturating_add(INSTRUCTIONS_FOR_A_WALK_BEGUN),
            Self::StreamsWalked { streams } => u64::from(streams)
                .saturating_mul(INSTRUCTIONS_FOR_A_STREAM_WALKED)
                .saturating_add(INSTRUCTIONS_FOR_A_WALK_BEGUN),
            Self::FileWalked => INSTRUCTIONS_FOR_A_FILE_WALKED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SevenZipHeaderWork;

    #[test]
    fn a_header_is_charged_for_every_part_of_it_that_is_read() {
        let one_more = [
            (
                SevenZipHeaderWork::FieldRead { bytes: 1 },
                SevenZipHeaderWork::FieldRead { bytes: 2 },
            ),
            (
                SevenZipHeaderWork::FlagsLookedUp { flags: 1 },
                SevenZipHeaderWork::FlagsLookedUp { flags: 2 },
            ),
            (
                SevenZipHeaderWork::FlagsCounted { bytes: 1 },
                SevenZipHeaderWork::FlagsCounted { bytes: 2 },
            ),
            (
                SevenZipHeaderWork::NameRead { characters: 1 },
                SevenZipHeaderWork::NameRead { characters: 2 },
            ),
            (
                SevenZipHeaderWork::FoldersWalked { folders: 1 },
                SevenZipHeaderWork::FoldersWalked { folders: 2 },
            ),
            (
                SevenZipHeaderWork::StreamsWalked { streams: 1 },
                SevenZipHeaderWork::StreamsWalked { streams: 2 },
            ),
        ];
        for (fewer, more) in one_more {
            assert!(more.instructions() > fewer.instructions(), "{more:?}");
        }
        let by_itself = [
            SevenZipHeaderWork::FieldRead { bytes: 0 },
            SevenZipHeaderWork::NameRead { characters: 0 },
            SevenZipHeaderWork::FolderRead,
            SevenZipHeaderWork::CoderRead,
            SevenZipHeaderWork::FoldersWalked { folders: 0 },
            SevenZipHeaderWork::StreamsWalked { streams: 0 },
            SevenZipHeaderWork::FileWalked,
        ];
        for work in by_itself {
            assert!(work.instructions() > 0, "{work:?}");
        }
    }
}
