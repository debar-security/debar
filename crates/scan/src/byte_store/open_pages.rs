use std::collections::HashMap;

use debar_platform::spill::{PAGE_BYTES, PageInChunk, Seal};

type PageKey = (Seal, PageInChunk);

pub struct OpenPages {
    pages: Vec<OpenPage>,
    where_open: HashMap<PageKey, usize>,
    most_recent: Option<usize>,
    least_recent: Option<usize>,
    most_kept: usize,
}

struct OpenPage {
    key: PageKey,
    bytes: Box<[u8]>,
    newer: Option<usize>,
    older: Option<usize>,
}

impl OpenPages {
    pub fn keeping(most_kept: usize) -> Self {
        Self {
            pages: Vec::new(),
            where_open: HashMap::new(),
            most_recent: None,
            least_recent: None,
            most_kept,
        }
    }

    pub fn already_open(&self, seal: Seal, page: PageInChunk) -> Option<&[u8]> {
        let at = *self.where_open.get(&(seal, page))?;
        self.pages.get(at).map(|open| &*open.bytes)
    }

    pub fn page<E>(
        &mut self,
        seal: Seal,
        page: PageInChunk,
        open: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<&[u8], E> {
        let key = (seal, page);
        let at = match self.where_open.get(&key) {
            Some(&at) => {
                self.unlink(at);
                at
            }
            None => self.opened_into_a_free_page(key, open)?,
        };
        self.link_as_the_most_recent(at);
        Ok(self.pages.get(at).map_or(&[], |open| &*open.bytes))
    }

    fn opened_into_a_free_page<E>(
        &mut self,
        key: PageKey,
        open: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<usize, E> {
        let at = match self.least_recent {
            Some(oldest) if self.pages.len() >= self.most_kept => {
                self.unlink(oldest);
                if let Some(evicted) = self.pages.get(oldest)
                    && self.where_open.get(&evicted.key) == Some(&oldest)
                {
                    self.where_open.remove(&evicted.key);
                }
                oldest
            }
            _ => {
                self.room_for_one_more_page_within_the_most_kept();
                self.pages.push(OpenPage {
                    key,
                    bytes: vec![0; PAGE_BYTES].into_boxed_slice(),
                    newer: None,
                    older: None,
                });
                self.pages.len().saturating_sub(1)
            }
        };
        let Some(free) = self.pages.get_mut(at) else {
            return Ok(at);
        };
        free.key = key;
        if let Err(error) = open(&mut free.bytes) {
            self.link_as_the_least_recent(at);
            return Err(error);
        }
        self.where_open.insert(key, at);
        Ok(at)
    }

    fn room_for_one_more_page_within_the_most_kept(&mut self) {
        let open = self.pages.len();
        if open < self.pages.capacity() {
            return;
        }
        let doubled = open.max(1);
        let most_more = self.most_kept.saturating_sub(open).max(1);
        self.pages.reserve_exact(doubled.min(most_more));
    }

    fn unlink(&mut self, at: usize) {
        let Some(page) = self.pages.get_mut(at) else {
            return;
        };
        let (newer, older) = (page.newer.take(), page.older.take());
        match newer.and_then(|newer| self.pages.get_mut(newer)) {
            Some(newer_page) => newer_page.older = older,
            None => self.most_recent = older,
        }
        match older.and_then(|older| self.pages.get_mut(older)) {
            Some(older_page) => older_page.newer = newer,
            None => self.least_recent = newer,
        }
    }

    fn link_as_the_most_recent(&mut self, at: usize) {
        let previous = self.most_recent.replace(at);
        if let Some(page) = self.pages.get_mut(at) {
            page.older = previous;
            page.newer = None;
        }
        match previous.and_then(|previous| self.pages.get_mut(previous)) {
            Some(previous_page) => previous_page.newer = Some(at),
            None => self.least_recent = Some(at),
        }
    }

    fn link_as_the_least_recent(&mut self, at: usize) {
        let previous = self.least_recent.replace(at);
        if let Some(page) = self.pages.get_mut(at) {
            page.newer = previous;
            page.older = None;
        }
        match previous.and_then(|previous| self.pages.get_mut(previous)) {
            Some(previous_page) => previous_page.older = Some(at),
            None => self.most_recent = Some(at),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use super::{OpenPage, PageKey};

    use crate::peak_memory::BOOKKEEPING_BYTES_PER_OPEN_PAGE as BOOKKEEPING_BYTES_PER_OPEN_PAGE_STATED;
    const HASH_MAP_BUCKETS_PER_ENTRY_AT_MOST: u64 = 3;
    const HASH_MAP_CONTROL_BYTES_PER_BUCKET: u64 = 1;
    const ALLOCATOR_OVERHEAD_OF_A_PAGE_AT_MOST: u64 = 32;

    fn widened(bytes: usize) -> u64 {
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }

    #[test]
    fn the_stated_bookkeeping_covers_a_page_entry_its_map_buckets_and_its_allocation() {
        let map_buckets = HASH_MAP_BUCKETS_PER_ENTRY_AT_MOST
            * (widened(size_of::<(PageKey, usize)>()) + HASH_MAP_CONTROL_BYTES_PER_BUCKET);
        let needed =
            widened(size_of::<OpenPage>()) + map_buckets + ALLOCATOR_OVERHEAD_OF_A_PAGE_AT_MOST;
        assert!(
            needed <= BOOKKEEPING_BYTES_PER_OPEN_PAGE_STATED,
            "{needed} bytes of bookkeeping per open page, more than the {BOOKKEEPING_BYTES_PER_OPEN_PAGE_STATED} stated"
        );
    }
}
