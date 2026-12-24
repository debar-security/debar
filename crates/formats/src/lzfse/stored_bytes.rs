use crate::lzfse::Stop;
use crate::lzfse::commands::{Command, Commands};
use crate::lzfse::feed::Feed;

pub struct StoredBytes {
    left: usize,
}

impl StoredBytes {
    pub fn declared(raw_bytes: u32) -> Self {
        Self {
            left: usize::try_from(raw_bytes).unwrap_or(usize::MAX),
        }
    }
}

impl Commands for StoredBytes {
    fn next(&mut self, _feed: &mut Feed<'_>) -> Result<Option<Command>, Stop> {
        Ok(Some(std::mem::take(&mut self.left))
            .filter(|left| *left > 0)
            .map(|literals| Command {
                literals,
                matched: None,
            }))
    }

    fn literals(&mut self, feed: &mut Feed<'_>, into: &mut [u8]) -> Result<usize, Stop> {
        feed.read_some(into)
    }
}
