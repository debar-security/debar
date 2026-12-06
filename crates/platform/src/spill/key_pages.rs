use std::fmt;
use std::hint::black_box;
use std::io;
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aes_gcm::{Aes256Gcm, KeyInit};
use memmap2::MmapMut;
use zeroize::Zeroize;

use super::held_on_page::{HeldOnPage, NotPlaced};
use super::sealing::ScanKey;
use crate::randomness::{RandomnessUnavailable, fill_with_random_bytes};

const KEY_BYTES: usize = 32;
const PAGE_BYTES: usize = 4096;
const STACK_BYTES_WIPED_AFTER_MAKING_A_CIPHER: usize = 16 * 1024;

#[derive(Debug)]
pub enum KeyPagesError {
    TooManyScans { scans_at_once: NonZeroUsize },
    Map { reason: io::Error },
    Lock { reason: io::Error },
    KeepOutOfCoreDumps { reason: io::Error },
    EveryKeyTaken { scans_at_once: NonZeroUsize },
    CipherDoesNotFit,
    Randomness(RandomnessUnavailable),
}

impl fmt::Display for KeyPagesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyScans { scans_at_once } => write!(
                formatter,
                "no memory can hold spill keys for {scans_at_once} scans at once"
            ),
            Self::Map { reason } => {
                write!(formatter, "cannot make the pages for spill keys: {reason}")
            }
            Self::Lock { reason } => write!(
                formatter,
                "cannot lock the spill key pages in memory, so they could be swapped to disk: {reason}; raise the memory-lock limit (ulimit -l, or LimitMEMLOCK under systemd)"
            ),
            Self::KeepOutOfCoreDumps { reason } => write!(
                formatter,
                "cannot keep the spill key pages out of core dumps: {reason}"
            ),
            Self::EveryKeyTaken { scans_at_once } => write!(
                formatter,
                "every spill key is taken: the key pages hold keys for {scans_at_once} scans at once"
            ),
            Self::CipherDoesNotFit => {
                write!(
                    formatter,
                    "a scan's spill cipher does not fit on its key page"
                )
            }
            Self::Randomness(error) => write!(formatter, "cannot draw a spill key: {error}"),
        }
    }
}

impl std::error::Error for KeyPagesError {}

pub struct KeyPages {
    scans_at_once: NonZeroUsize,
    free: Mutex<Vec<MmapMut>>,
}

impl KeyPages {
    pub fn lock(scans_at_once: NonZeroUsize) -> Result<Arc<Self>, KeyPagesError> {
        let page_bytes = size_of::<Aes256Gcm>()
            .checked_add(KEY_BYTES)
            .and_then(|bytes| bytes.checked_next_multiple_of(PAGE_BYTES))
            .ok_or(KeyPagesError::CipherDoesNotFit)?;
        let mut free = Vec::new();
        free.try_reserve_exact(scans_at_once.get())
            .map_err(|_| KeyPagesError::TooManyScans { scans_at_once })?;
        for _ in 0..scans_at_once.get() {
            free.push(locked_page(page_bytes)?);
        }
        Ok(Arc::new(Self {
            scans_at_once,
            free: Mutex::new(free),
        }))
    }

    pub fn key_for_a_scan(self: &Arc<Self>) -> Result<ScanKey, KeyPagesError> {
        let page = self
            .free_pages()
            .pop()
            .ok_or(KeyPagesError::EveryKeyTaken {
                scans_at_once: self.scans_at_once,
            })?;
        let placed = HeldOnPage::place(page, cipher_from_a_key_drawn_here);
        wipe_the_stack_a_cipher_was_made_on();
        match placed {
            Ok(cipher) => Ok(ScanKey::new(Arc::clone(self), cipher)),
            Err(NotPlaced::DoesNotFit(page)) => {
                self.give_back(page);
                Err(KeyPagesError::CipherDoesNotFit)
            }
            Err(NotPlaced::NotMade(page, error)) => {
                self.give_back(page);
                Err(error)
            }
        }
    }

    pub(super) fn give_back(&self, mut page: MmapMut) {
        page.zeroize();
        self.free_pages().push(page);
    }

    fn free_pages(&self) -> MutexGuard<'_, Vec<MmapMut>> {
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for KeyPages {
    fn drop(&mut self) {
        for page in self.free_pages().iter_mut() {
            page.zeroize();
        }
    }
}

fn locked_page(bytes: usize) -> Result<MmapMut, KeyPagesError> {
    let page = MmapMut::map_anon(bytes).map_err(|reason| KeyPagesError::Map { reason })?;
    page.lock()
        .map_err(|reason| KeyPagesError::Lock { reason })?;
    page.advise(memmap2::Advice::DontDump)
        .map_err(|reason| KeyPagesError::KeepOutOfCoreDumps { reason })?;
    Ok(page)
}

fn cipher_from_a_key_drawn_here(scratch: &mut [u8]) -> Result<Aes256Gcm, KeyPagesError> {
    let (key, _) = scratch
        .split_first_chunk_mut::<KEY_BYTES>()
        .ok_or(KeyPagesError::CipherDoesNotFit)?;
    fill_with_random_bytes(key).map_err(KeyPagesError::Randomness)?;
    Ok(Aes256Gcm::new((&*key).into()))
}

#[inline(never)]
fn wipe_the_stack_a_cipher_was_made_on() {
    let mut stack = [0_u8; STACK_BYTES_WIPED_AFTER_MAKING_A_CIPHER];
    stack.zeroize();
    black_box(&stack);
}
