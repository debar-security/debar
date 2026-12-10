use std::collections::VecDeque;

use debar_platform::spill::{PAGE_BYTES, PageInChunk, Seal};

pub struct OpenPages {
    most_recent_first: VecDeque<OpenPage>,
    most_kept: usize,
}

struct OpenPage {
    seal: Seal,
    page: PageInChunk,
    bytes: Box<[u8]>,
}

impl OpenPages {
    pub const fn keeping(most_kept: usize) -> Self {
        Self {
            most_recent_first: VecDeque::new(),
            most_kept,
        }
    }

    pub fn already_open(&self, seal: Seal, page: PageInChunk) -> Option<&[u8]> {
        self.most_recent_first
            .iter()
            .find(|open| open.seal == seal && open.page == page)
            .map(|open| &*open.bytes)
    }

    pub fn page<E>(
        &mut self,
        seal: Seal,
        page: PageInChunk,
        open: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<&[u8], E> {
        let found = self
            .most_recent_first
            .iter()
            .position(|open| open.seal == seal && open.page == page);
        let opened = if let Some(opened) = found.and_then(|at| self.most_recent_first.remove(at)) {
            opened
        } else {
            let mut bytes = if self.most_recent_first.len() >= self.most_kept {
                self.most_recent_first
                    .pop_back()
                    .map_or_else(|| vec![0; PAGE_BYTES].into_boxed_slice(), |old| old.bytes)
            } else {
                vec![0; PAGE_BYTES].into_boxed_slice()
            };
            open(&mut bytes)?;
            OpenPage { seal, page, bytes }
        };
        self.most_recent_first.push_front(opened);
        Ok(self
            .most_recent_first
            .front()
            .map_or(&[], |open| &*open.bytes))
    }
}
