use std::collections::BTreeMap;

use crate::pdf::searchable::Searchable;

const ENCRYPT_KEY: &[u8] = b"/Encrypt";
const TRAILER_WINDOW: u64 = 2048;

pub fn ends_with_an_encrypt_key(document: &(impl Searchable + ?Sized)) -> bool {
    let length = document.length();
    let mut at = length.saturating_sub(TRAILER_WINDOW);
    while let Some(found) = document.find(ENCRYPT_KEY, at, length) {
        let after = found.saturating_add(Searchable::length(ENCRYPT_KEY));
        if document.byte(after).is_none_or(ends_a_name) {
            return true;
        }
        at = found.saturating_add(1);
    }
    false
}

#[derive(Debug, Default)]
pub struct EncryptKeyWatch {
    edges_of_pages_read: BTreeMap<u64, PageEdges>,
    seen: bool,
}

#[derive(Debug)]
struct PageEdges {
    first_bytes: Vec<u8>,
    last_bytes: Vec<u8>,
}

impl EncryptKeyWatch {
    pub const fn seen(&self) -> bool {
        self.seen
    }

    pub fn read_whole(&mut self, document: &[u8]) {
        self.seen |= holds_the_encrypt_key(document);
    }

    pub fn read(&mut self, page_number: u64, page: &[u8]) {
        if self.seen {
            return;
        }
        let edges = PageEdges {
            first_bytes: page.iter().take(ENCRYPT_KEY.len()).copied().collect(),
            last_bytes: page
                .get(page.len().saturating_sub(ENCRYPT_KEY.len())..)
                .unwrap_or_default()
                .to_vec(),
        };
        let joined_with_the_page_before = page_number
            .checked_sub(1)
            .and_then(|before| self.edges_of_pages_read.get(&before))
            .is_some_and(|before| joined_holds_the_key(&before.last_bytes, &edges.first_bytes));
        let joined_with_the_page_after = page_number
            .checked_add(1)
            .and_then(|after| self.edges_of_pages_read.get(&after))
            .is_some_and(|after| joined_holds_the_key(&edges.last_bytes, &after.first_bytes));
        self.seen = holds_the_encrypt_key(page)
            || joined_with_the_page_before
            || joined_with_the_page_after;
        self.edges_of_pages_read.insert(page_number, edges);
    }
}

fn joined_holds_the_key(end_of_one_page: &[u8], start_of_the_next: &[u8]) -> bool {
    let mut joined = end_of_one_page.to_vec();
    joined.extend_from_slice(start_of_the_next);
    holds_the_encrypt_key(&joined)
}

fn holds_the_encrypt_key(bytes: &[u8]) -> bool {
    let length = Searchable::length(bytes);
    let mut at = 0;
    while let Some(found) = bytes.find(ENCRYPT_KEY, at, length) {
        at = found.saturating_add(Searchable::length(ENCRYPT_KEY));
        if bytes.byte(at).is_some_and(ends_a_name) {
            return true;
        }
    }
    false
}

const fn ends_a_name(byte: u8) -> bool {
    matches!(
        byte,
        0 | b'\t'
            | b'\n'
            | 0x0c
            | b'\r'
            | b' '
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}
