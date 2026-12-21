use std::fmt;
use std::sync::Arc;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, Nonce};

use super::held_on_page::HeldOnPage;
use super::key_pages::KeyPages;

pub const PAGE_BYTES: usize = 4096;
pub const PAGES_PER_CHUNK: usize = 32;
pub const CHUNK_BYTES: usize = PAGE_BYTES * PAGES_PER_CHUNK;
const TAG_BYTES: usize = 16;
pub const SLOT_BYTES: usize = CHUNK_BYTES + PAGES_PER_CHUNK * TAG_BYTES;

const NONCE_BYTES: usize = 12;
const PAGE_BINDING_BYTES: usize = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpilledContent {
    Stack,
    StreamBytes,
    ProgramBuffers,
}

impl SpilledContent {
    const fn code(self) -> u8 {
        match self {
            Self::Stack => 1,
            Self::StreamBytes => 2,
            Self::ProgramBuffers => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkPlace {
    pub content: SpilledContent,
    pub chunk: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageInChunk(u8);

impl PageInChunk {
    #[must_use]
    pub fn new(index: usize) -> Option<Self> {
        if index < PAGES_PER_CHUNK {
            u8::try_from(index).ok().map(Self)
        } else {
            None
        }
    }

    #[must_use]
    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    fn every() -> impl Iterator<Item = Self> {
        (0..PAGES_PER_CHUNK).filter_map(Self::new)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seal(u64);

pub struct SealedSlot {
    pages: Box<[[u8; PAGE_BYTES]]>,
    tags: [[u8; TAG_BYTES]; PAGES_PER_CHUNK],
}

impl Default for SealedSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl SealedSlot {
    #[must_use]
    pub fn new() -> Self {
        Self {
            pages: vec![[0; PAGE_BYTES]; PAGES_PER_CHUNK].into_boxed_slice(),
            tags: [[0; TAG_BYTES]; PAGES_PER_CHUNK],
        }
    }

    #[must_use]
    pub fn byte(&self, offset: usize) -> Option<u8> {
        match offset.checked_sub(CHUNK_BYTES) {
            None => self.pages.as_flattened().get(offset).copied(),
            Some(into_the_tags) => self.tags.as_flattened().get(into_the_tags).copied(),
        }
    }

    pub fn byte_mut(&mut self, offset: usize) -> Option<&mut u8> {
        match offset.checked_sub(CHUNK_BYTES) {
            None => self.pages.as_flattened_mut().get_mut(offset),
            Some(into_the_tags) => self.tags.as_flattened_mut().get_mut(into_the_tags),
        }
    }

    pub(super) fn ciphertext(&self) -> &[u8] {
        self.pages.as_flattened()
    }

    pub(super) fn tags(&self) -> &[u8] {
        self.tags.as_flattened()
    }

    pub(super) fn ciphertext_mut(&mut self) -> &mut [u8] {
        self.pages.as_flattened_mut()
    }

    pub(super) fn tags_mut(&mut self) -> &mut [u8] {
        self.tags.as_flattened_mut()
    }

    pub(super) fn page(&self, page: PageInChunk) -> Option<(&[u8; PAGE_BYTES], &[u8; TAG_BYTES])> {
        Some((self.pages.get(page.index())?, self.tags.get(page.index())?))
    }

    pub(super) fn page_mut(
        &mut self,
        page: PageInChunk,
    ) -> Option<(&mut [u8; PAGE_BYTES], &mut [u8; TAG_BYTES])> {
        let ciphertext = self.pages.get_mut(page.index())?;
        let tag = self.tags.get_mut(page.index())?;
        Some((ciphertext, tag))
    }
}

pub(super) fn ciphertext_offset_in_slot(page: PageInChunk) -> Option<usize> {
    page.index().checked_mul(PAGE_BYTES)
}

pub(super) fn tag_offset_in_slot(page: PageInChunk) -> Option<usize> {
    page.index()
        .checked_mul(TAG_BYTES)
        .and_then(|into_the_tags| into_the_tags.checked_add(CHUNK_BYTES))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealingError {
    NotAChunk { length: usize },
    SealsRanOut,
    CipherRefused,
    KeyNotOnItsPage,
}

impl fmt::Display for SealingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAChunk { length } => write!(
                formatter,
                "a chunk of {length} bytes cannot be sealed; a chunk holds 1 to {CHUNK_BYTES} bytes"
            ),
            Self::SealsRanOut => write!(formatter, "this scan's spill key has sealed all it may"),
            Self::CipherRefused => write!(formatter, "the cipher refused to seal a page"),
            Self::KeyNotOnItsPage => {
                write!(formatter, "this scan's spill key is not on the key pages")
            }
        }
    }
}

impl std::error::Error for SealingError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpeningError {
    NotAPage { length: usize },
    NotAChunk { length: usize },
    DoesNotOpen { page: PageInChunk },
    KeyNotOnItsPage,
}

impl fmt::Display for OpeningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAPage { length } => write!(
                formatter,
                "a page of {length} bytes cannot be opened; a page holds 1 to {PAGE_BYTES} bytes"
            ),
            Self::NotAChunk { length } => write!(
                formatter,
                "a chunk of {length} bytes cannot be opened; a chunk holds 1 to {CHUNK_BYTES} bytes"
            ),
            Self::DoesNotOpen { page } => write!(
                formatter,
                "spilled page {} does not open: its bytes were changed, or are not its chunk's last seal",
                page.index()
            ),
            Self::KeyNotOnItsPage => {
                write!(formatter, "this scan's spill key is not on the key pages")
            }
        }
    }
}

impl std::error::Error for OpeningError {}

pub struct ScanKey {
    pages: Arc<KeyPages>,
    cipher: HeldOnPage<Aes256Gcm>,
    next_seal: Option<u64>,
}

impl ScanKey {
    pub(super) fn new(pages: Arc<KeyPages>, cipher: HeldOnPage<Aes256Gcm>) -> Self {
        Self {
            pages,
            cipher,
            next_seal: Some(0),
        }
    }

    pub fn seal_chunk(
        &mut self,
        place: ChunkPlace,
        chunk: &[u8],
        into: &mut SealedSlot,
    ) -> Result<Seal, SealingError> {
        if chunk.is_empty() || chunk.len() > CHUNK_BYTES {
            return Err(SealingError::NotAChunk {
                length: chunk.len(),
            });
        }
        let seal = self.take_the_next_seal()?;
        let cipher = self.cipher().ok_or(SealingError::KeyNotOnItsPage)?;
        for (page, plain) in PageInChunk::every().zip(chunk.chunks(PAGE_BYTES)) {
            let (ciphertext, tag) = into.page_mut(page).ok_or(SealingError::CipherRefused)?;
            let (sealed, unused) = ciphertext.split_at_mut(plain.len());
            sealed.copy_from_slice(plain);
            unused.fill(0);
            let made = cipher
                .encrypt_inout_detached(
                    &nonce(seal, page),
                    &page_binding(place, page, plain.len(), seal),
                    sealed.into(),
                )
                .map_err(|_| SealingError::CipherRefused)?;
            tag.copy_from_slice(&made);
        }
        let pages_sealed = chunk.len().div_ceil(PAGE_BYTES);
        for unused_page in PageInChunk::every().skip(pages_sealed) {
            if let Some((ciphertext, tag)) = into.page_mut(unused_page) {
                ciphertext.fill(0);
                tag.fill(0);
            }
        }
        Ok(seal)
    }

    pub fn seal_page(
        &mut self,
        place: ChunkPlace,
        page: PageInChunk,
        plain: &[u8; PAGE_BYTES],
        into: &mut SealedSlot,
    ) -> Result<Seal, SealingError> {
        let seal = self.take_the_next_seal()?;
        let cipher = self.cipher().ok_or(SealingError::KeyNotOnItsPage)?;
        let (ciphertext, tag) = into.page_mut(page).ok_or(SealingError::CipherRefused)?;
        ciphertext.copy_from_slice(plain);
        let made = cipher
            .encrypt_inout_detached(
                &nonce(seal, page),
                &page_binding(place, page, PAGE_BYTES, seal),
                ciphertext.as_mut_slice().into(),
            )
            .map_err(|_| SealingError::CipherRefused)?;
        tag.copy_from_slice(&made);
        Ok(seal)
    }

    pub fn open_page(
        &self,
        sealed: &SealedSlot,
        place: ChunkPlace,
        seal: Seal,
        page: PageInChunk,
        into: &mut [u8],
    ) -> Result<(), OpeningError> {
        if into.is_empty() || into.len() > PAGE_BYTES {
            return Err(OpeningError::NotAPage { length: into.len() });
        }
        let cipher = self.cipher().ok_or(OpeningError::KeyNotOnItsPage)?;
        open_one_page(cipher, sealed, place, seal, page, into)
    }

    pub fn open_chunk(
        &self,
        sealed: &SealedSlot,
        place: ChunkPlace,
        seal: Seal,
        into: &mut [u8],
    ) -> Result<(), OpeningError> {
        if into.is_empty() || into.len() > CHUNK_BYTES {
            return Err(OpeningError::NotAChunk { length: into.len() });
        }
        let cipher = self.cipher().ok_or(OpeningError::KeyNotOnItsPage)?;
        for (page, plain) in PageInChunk::every().zip(into.chunks_mut(PAGE_BYTES)) {
            open_one_page(cipher, sealed, place, seal, page, plain)?;
        }
        Ok(())
    }

    fn take_the_next_seal(&mut self) -> Result<Seal, SealingError> {
        let seal = self.next_seal.ok_or(SealingError::SealsRanOut)?;
        self.next_seal = seal.checked_add(1);
        Ok(Seal(seal))
    }

    fn cipher(&self) -> Option<&Aes256Gcm> {
        self.cipher.get()
    }
}

impl Drop for ScanKey {
    fn drop(&mut self) {
        if let Some(page) = self.cipher.take_back_the_page() {
            self.pages.give_back(page);
        }
    }
}

fn open_one_page(
    cipher: &Aes256Gcm,
    sealed: &SealedSlot,
    place: ChunkPlace,
    seal: Seal,
    page: PageInChunk,
    into: &mut [u8],
) -> Result<(), OpeningError> {
    let does_not_open = OpeningError::DoesNotOpen { page };
    let ciphertext = sealed
        .pages
        .get(page.index())
        .and_then(|page_bytes| page_bytes.get(..into.len()))
        .ok_or(does_not_open)?;
    let tag = sealed.tags.get(page.index()).ok_or(does_not_open)?;
    into.copy_from_slice(ciphertext);
    let opened = cipher.decrypt_inout_detached(
        &nonce(seal, page),
        &page_binding(place, page, into.len(), seal),
        (&mut *into).into(),
        tag.into(),
    );
    if opened.is_err() {
        into.fill(0);
        return Err(does_not_open);
    }
    Ok(())
}

fn nonce(seal: Seal, page: PageInChunk) -> Nonce<aes_gcm::aead::consts::U12> {
    let mut nonce = [0; NONCE_BYTES];
    let (counter, index) = nonce.split_at_mut(8);
    counter.copy_from_slice(&seal.0.to_be_bytes());
    index.copy_from_slice(&u32::from(page.0).to_be_bytes());
    nonce.into()
}

fn page_binding(
    place: ChunkPlace,
    page: PageInChunk,
    length: usize,
    seal: Seal,
) -> [u8; PAGE_BINDING_BYTES] {
    let length = u32::try_from(length).unwrap_or(u32::MAX);
    let mut binding = [0; PAGE_BINDING_BYTES];
    let parts: [&[u8]; 5] = [
        &[place.content.code()],
        &place.chunk.to_be_bytes(),
        &u32::from(page.0).to_be_bytes(),
        &length.to_be_bytes(),
        &seal.0.to_be_bytes(),
    ];
    let mut rest = binding.as_mut_slice();
    for part in parts {
        let (written, after) = rest.split_at_mut(part.len());
        written.copy_from_slice(part);
        rest = after;
    }
    binding
}
