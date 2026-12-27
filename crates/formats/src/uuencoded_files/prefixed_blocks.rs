use crate::encoded_lines::encoded_blocks::{BlockEnded, BlockSearch};
use crate::encoded_lines::lines::RawLine;

pub struct PrefixedBlocks {
    prefix: Vec<u8>,
    search: BlockSearch,
}

pub struct EndedBehindAPrefix {
    pub ended: Vec<BlockEnded>,
    pub prefix_went_on: bool,
}

impl PrefixedBlocks {
    pub fn starting_with(prefix: &[u8], line: &RawLine) -> Self {
        let mut blocks = Self {
            prefix: prefix.to_vec(),
            search: BlockSearch::default(),
        };
        blocks.next(line);
        blocks
    }

    pub const fn characters_before_each_line(&self) -> usize {
        self.prefix.len()
    }

    pub fn data_of<'l>(&self, line: &'l RawLine) -> Option<&'l [u8]> {
        self.search
            .a_uuencoded_block_is_open()
            .then(|| line.text.strip_prefix(self.prefix.as_slice()))
            .flatten()
    }

    pub const fn took_the_line(&self) -> bool {
        self.search.a_block_took_the_line()
    }

    pub fn next(&mut self, line: &RawLine) -> EndedBehindAPrefix {
        let Some(behind) = line.text.strip_prefix(self.prefix.as_slice()) else {
            return self.end(line.start);
        };
        let behind = RawLine {
            text: behind.to_vec(),
            ..*line
        };
        self.search.next(&behind, line.after(), false, false);
        EndedBehindAPrefix {
            ended: self.search.take_ended(),
            prefix_went_on: true,
        }
    }

    pub fn goes_on(&mut self, line: &RawLine) {
        self.search.goes_on(line);
    }

    pub fn end(&mut self, at: u64) -> EndedBehindAPrefix {
        self.search.end(at);
        EndedBehindAPrefix {
            ended: self.search.take_ended(),
            prefix_went_on: false,
        }
    }
}
