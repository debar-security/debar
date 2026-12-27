use crate::module::{ModuleError, ObjectWindow};

const PIECE: u64 = 8 * 1024;
pub const INFLATING_WINDOW: u64 = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TheReferencesEnd {
    KeepsAllBefore { at: u64 },
    LosesWhatItsWindowHolds { at: u64, after_a_block: u64 },
    LosesThePieceItEndsIn { at: u64 },
    LosesItsLastPass { at: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRead {
    ByItself,
    InAStream(ObjectWindow),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeptOfAFile {
    Whole,
    UpToTheEnd(u64),
}

pub const fn read_ahead_of(produced: u64) -> u64 {
    if produced.is_multiple_of(INFLATING_WINDOW) {
        INFLATING_WINDOW
    } else {
        INFLATING_WINDOW - 1
    }
}

pub fn last_piece_before(starts: u64, at: u64) -> u64 {
    let into = at.saturating_sub(starts);
    at.saturating_sub(into.checked_rem(PIECE).unwrap_or(0))
}

impl TheReferencesEnd {
    pub fn kept_of(
        self,
        file: FileRead,
        last_pass_began: impl FnOnce(u64, u64) -> Result<u64, ModuleError>,
    ) -> Result<KeptOfAFile, ModuleError> {
        let (starts, ends) = match file {
            FileRead::ByItself => (0, u64::MAX),
            FileRead::InAStream(window) => (window.offset, window.end()),
        };
        let kept_until = match self {
            Self::KeepsAllBefore { at } | Self::LosesItsLastPass { at } if at >= ends => None,
            Self::LosesThePieceItEndsIn { at } if at > ends => None,
            Self::KeepsAllBefore { at } => Some(at),
            Self::LosesItsLastPass { at } if at <= starts => Some(at),
            Self::LosesItsLastPass { at } => Some(last_pass_began(starts, at)?),
            Self::LosesThePieceItEndsIn { at } => {
                Some(last_piece_before(starts, at.saturating_sub(1)))
            }
            Self::LosesWhatItsWindowHolds { at, after_a_block } => {
                let is_seen_from = |taken: u64| {
                    taken >= after_a_block && taken.saturating_add(read_ahead_of(taken)) >= at
                };
                if file != FileRead::ByItself && is_seen_from(starts) {
                    return Ok(KeptOfAFile::UpToTheEnd(0));
                }
                let needed = after_a_block.max(at.saturating_sub(INFLATING_WINDOW));
                let pieces = needed.saturating_sub(starts).div_ceil(PIECE).max(1);
                let mut taken = starts.saturating_add(pieces.saturating_mul(PIECE));
                if !is_seen_from(taken) {
                    taken = taken.saturating_add(PIECE);
                }
                let taken = taken.min(ends);
                is_seen_from(taken).then_some(taken.min(at))
            }
        };
        Ok(kept_until.map_or(KeptOfAFile::Whole, |until| {
            KeptOfAFile::UpToTheEnd(until.saturating_sub(starts))
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn kept(end: TheReferencesEnd, file: FileRead) -> KeptOfAFile {
        end.kept_of(file, |starts, at| Ok(last_piece_before(starts, at)))
            .unwrap()
    }

    fn of_each_file(end: TheReferencesEnd, files: &[u64]) -> Vec<u64> {
        let mut offset = 4;
        let mut every = Vec::new();
        for &length in files {
            let window = ObjectWindow { offset, length };
            match kept(end, FileRead::InAStream(window)) {
                KeptOfAFile::Whole => every.push(length),
                KeptOfAFile::UpToTheEnd(kept) => {
                    every.push(kept);
                    break;
                }
            }
            offset = window.end().saturating_add(4);
        }
        every
    }

    #[test]
    fn a_damaged_deflate_stream_loses_what_its_window_still_holds() {
        let ends =
            |at, after_a_block| TheReferencesEnd::LosesWhatItsWindowHolds { at, after_a_block };
        for (at, after_a_block, wanted) in [
            (0, 0, 0),
            (5000, 0, 5000),
            (9000, 0, 8192),
            (40_959, 0, 8192),
            (40_960, 0, 16_384),
            (65_536, 0, 32_768),
            (9000, 9000, 9000),
            (20_000, 9000, 16_384),
        ] {
            assert_eq!(
                kept(ends(at, after_a_block), FileRead::ByItself),
                KeptOfAFile::UpToTheEnd(wanted),
                "{at} after {after_a_block}"
            );
        }
        assert_eq!(of_each_file(ends(30_000, 0), &[100, 200]), [0]);
        assert_eq!(
            of_each_file(ends(33_000, 0), &[100, 200, 90_000]),
            [100, 200]
        );
        assert_eq!(of_each_file(ends(60_000, 0), &[100, 50_000]), [100, 32_768]);
        assert_eq!(of_each_file(ends(120, 104), &[100, 200]), [100]);
    }

    #[test]
    fn a_block_whose_last_run_lacks_its_count_loses_the_piece_it_ends_in() {
        let ends = |at| TheReferencesEnd::LosesThePieceItEndsIn { at };
        for (at, wanted) in [(0, 0), (8192, 0), (8193, 8192), (16_384, 8192)] {
            assert_eq!(
                kept(ends(at), FileRead::ByItself),
                KeptOfAFile::UpToTheEnd(wanted),
                "{at}"
            );
        }
        assert_eq!(of_each_file(ends(104), &[100, 200]), [0]);
        assert_eq!(of_each_file(ends(105), &[100, 200]), [100, 0]);
        assert_eq!(
            of_each_file(ends(8600), &[100, 200, 9000]),
            [100, 200, 8192]
        );
    }

    #[test]
    fn a_damaged_lzma_stream_loses_its_last_pass() {
        let ends = |at| TheReferencesEnd::LosesItsLastPass { at };
        assert_eq!(
            kept(ends(9000), FileRead::ByItself),
            KeptOfAFile::UpToTheEnd(8192)
        );
        assert_eq!(of_each_file(ends(104), &[100, 200]), [100, 0]);
        assert_eq!(of_each_file(ends(9000), &[100, 20_000]), [100, 8192]);
    }

    #[test]
    fn a_stream_that_runs_dry_keeps_every_byte() {
        let ends = |at| TheReferencesEnd::KeepsAllBefore { at };
        assert_eq!(
            kept(ends(9000), FileRead::ByItself),
            KeptOfAFile::UpToTheEnd(9000)
        );
        assert_eq!(of_each_file(ends(104), &[100, 200]), [100, 0]);
        assert_eq!(of_each_file(ends(150), &[100, 200]), [100, 42]);
    }
}
