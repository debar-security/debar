use std::fmt;
use std::hint::black_box;
use std::io;
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::memory::AnonymousMapping;
use aes_gcm::{Aes256Gcm, KeyInit};
use zeroize::Zeroize;

use super::held_on_page::{HeldOnPage, NotPlaced};
use super::sealing::ScanKey;
use crate::randomness::{RandomnessUnavailable, fill_with_random_bytes};

const KEY_BYTES: usize = 32;
const PAGE_BYTES: usize = 4096;
const STACK_BYTES_WIPED_AFTER_MAKING_A_CIPHER: usize = 16 * 1024;

#[derive(Debug)]
pub enum KeyPagesError {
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
    page_bytes: usize,
    taken: Mutex<usize>,
}

impl KeyPages {
    pub fn up_to(scans_at_once: NonZeroUsize) -> Result<Arc<Self>, KeyPagesError> {
        let page_bytes = size_of::<Aes256Gcm>()
            .checked_add(KEY_BYTES)
            .and_then(|bytes| bytes.checked_next_multiple_of(PAGE_BYTES))
            .ok_or(KeyPagesError::CipherDoesNotFit)?;
        Ok(Arc::new(Self {
            scans_at_once,
            page_bytes,
            taken: Mutex::new(0),
        }))
    }

    pub fn key_for_a_scan(self: &Arc<Self>) -> Result<ScanKey, KeyPagesError> {
        self.take_a_key()?;
        let page = match locked_page(self.page_bytes) {
            Ok(page) => page,
            Err(error) => {
                self.give_back_a_key();
                return Err(error);
            }
        };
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

    pub(super) fn give_back(&self, page: AnonymousMapping) {
        drop(wiped(page));
        self.give_back_a_key();
    }

    fn take_a_key(&self) -> Result<(), KeyPagesError> {
        let mut taken = self.taken();
        if *taken >= self.scans_at_once.get() {
            return Err(KeyPagesError::EveryKeyTaken {
                scans_at_once: self.scans_at_once,
            });
        }
        *taken = taken.saturating_add(1);
        Ok(())
    }

    fn give_back_a_key(&self) {
        let mut taken = self.taken();
        *taken = taken.saturating_sub(1);
    }

    fn taken(&self) -> MutexGuard<'_, usize> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn wiped(mut page: AnonymousMapping) -> AnonymousMapping {
    page.zeroize();
    page
}

fn locked_page(bytes: usize) -> Result<AnonymousMapping, KeyPagesError> {
    let page = AnonymousMapping::of(bytes).map_err(|reason| KeyPagesError::Map { reason })?;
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use crate::memory::AnonymousMapping;

    use super::wiped;

    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot map memory")]
    fn a_key_page_given_back_is_wiped_before_it_is_released() {
        let mut page = AnonymousMapping::of(4096).unwrap();
        page.fill(0xa5);

        let page = wiped(page);

        assert!(page.iter().all(|byte| *byte == 0));
    }
}
