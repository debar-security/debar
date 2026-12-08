use memchr::memmem;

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
    next_page: u64,
    end_of_the_last_page: Vec<u8>,
    seen: bool,
}

impl EncryptKeyWatch {
    pub const fn seen(&self) -> bool {
        self.seen
    }

    pub fn read(&mut self, page_number: u64, page: &[u8]) {
        if self.seen || page_number != self.next_page {
            return;
        }
        let mut across = std::mem::take(&mut self.end_of_the_last_page);
        across.extend(page.iter().take(ENCRYPT_KEY.len()));
        self.seen = holds_the_encrypt_key(&across) || holds_the_encrypt_key(page);
        let kept_from = page.len().saturating_sub(ENCRYPT_KEY.len());
        self.end_of_the_last_page = page.get(kept_from..).unwrap_or_default().to_vec();
        self.next_page = self.next_page.saturating_add(1);
    }
}

fn holds_the_encrypt_key(bytes: &[u8]) -> bool {
    memmem::find_iter(bytes, ENCRYPT_KEY).any(|found| {
        bytes
            .get(found.saturating_add(ENCRYPT_KEY.len()))
            .is_some_and(|after| ends_a_name(*after))
    })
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
