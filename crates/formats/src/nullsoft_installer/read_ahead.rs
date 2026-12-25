use crate::nullsoft_installer::compression::Coding;

const WINDOW_READ_AHEAD: u64 = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    FillsItsWindowUpToTheEndOfABlock,
    TakesABlockWhole,
    TakesWhatItNeeds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LastBytesNeeded {
    at: u64,
    after_a_block_that_ended_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadAhead {
    reach: Reach,
    last_bytes_needed: Option<LastBytesNeeded>,
}

impl ReadAhead {
    pub const fn of(coding: Coding) -> Self {
        Self {
            reach: match coding {
                Coding::Deflate(_) => Reach::FillsItsWindowUpToTheEndOfABlock,
                Coding::Bzip2 => Reach::TakesABlockWhole,
                Coding::Lzma(_) => Reach::TakesWhatItNeeds,
            },
            last_bytes_needed: None,
        }
    }

    pub fn needs_the_last_bytes_at(&mut self, at: u64, after_a_block_that_ended_at: u64) {
        self.last_bytes_needed.get_or_insert(LastBytesNeeded {
            at,
            after_a_block_that_ended_at,
        });
    }

    pub const fn bytes_past_a_file(&self) -> u64 {
        match self.reach {
            Reach::FillsItsWindowUpToTheEndOfABlock => WINDOW_READ_AHEAD,
            Reach::TakesABlockWhole => 1,
            Reach::TakesWhatItNeeds => 0,
        }
    }

    pub fn leaves_no_file_from(&self, produced: u64) -> bool {
        let Some(needed) = self.last_bytes_needed else {
            return false;
        };
        if produced == 0 {
            return false;
        }
        match self.reach {
            Reach::FillsItsWindowUpToTheEndOfABlock => {
                let at_the_start_of_the_window = produced.is_multiple_of(WINDOW_READ_AHEAD);
                let ahead = if at_the_start_of_the_window {
                    WINDOW_READ_AHEAD
                } else {
                    WINDOW_READ_AHEAD - 1
                };
                produced >= needed.after_a_block_that_ended_at
                    && needed.at.saturating_sub(produced) <= ahead
            }
            Reach::TakesABlockWhole => produced >= needed.at,
            Reach::TakesWhatItNeeds => produced > needed.at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ReadAhead, WINDOW_READ_AHEAD};
    use crate::deflate_decoder::StoredLengths;
    use crate::nullsoft_installer::compression::Coding;
    use crate::nullsoft_installer::lzma_block::FilterByte;

    fn needing(coding: Coding, at: u64, after: u64) -> ReadAhead {
        let mut read_ahead = ReadAhead::of(coding);
        assert!(!read_ahead.leaves_no_file_from(at));
        read_ahead.needs_the_last_bytes_at(at, after);
        read_ahead
    }

    #[test]
    fn a_window_is_filled_as_far_as_it_holds_and_no_further_than_a_block() {
        let deflate = Coding::Deflate(StoredLengths::Alone);
        let at = 3 * WINDOW_READ_AHEAD;
        let one_block = needing(deflate, at, 0);
        assert!(one_block.leaves_no_file_from(at - WINDOW_READ_AHEAD));
        assert!(!one_block.leaves_no_file_from(at - WINDOW_READ_AHEAD - 1));
        let one_block = needing(deflate, at + 9, 0);
        assert!(!one_block.leaves_no_file_from(at + 9 - WINDOW_READ_AHEAD));
        assert!(one_block.leaves_no_file_from(at + 10 - WINDOW_READ_AHEAD));
        let all_of_it = needing(deflate, 9, 0);
        assert!(!all_of_it.leaves_no_file_from(0));
        assert!(all_of_it.leaves_no_file_from(1));
        let two_blocks = needing(deflate, at, at - 5);
        assert!(!two_blocks.leaves_no_file_from(at - 6));
        assert!(two_blocks.leaves_no_file_from(at - 5));
    }

    #[test]
    fn a_block_is_taken_whole_with_its_first_byte() {
        let first = needing(Coding::Bzip2, 0, 0);
        assert!(!first.leaves_no_file_from(0));
        assert!(first.leaves_no_file_from(1));
        let later = needing(Coding::Bzip2, 900, 900);
        assert!(!later.leaves_no_file_from(899));
        assert!(later.leaves_no_file_from(900));
    }

    #[test]
    fn nothing_is_taken_that_no_file_needs() {
        let lzma = needing(Coding::Lzma(FilterByte::NotWritten), 100, 100);
        assert!(!lzma.leaves_no_file_from(100));
        assert!(lzma.leaves_no_file_from(101));
    }
}
