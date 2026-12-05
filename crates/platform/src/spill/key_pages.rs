use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use memmap2::MmapMut;
use zeroize::Zeroize;

use super::sealing::ScanKey;
use crate::randomness::{RandomnessUnavailable, fill_with_random_bytes};

const KEY_BYTES: usize = 32;
const KEYS_PER_PAGE: usize = 128;
const KEY_PAGE_BYTES: usize = KEY_BYTES * KEYS_PER_PAGE;

#[derive(Debug)]
pub enum KeyPagesError {
    TooManyScans { scans_at_once: NonZeroUsize },
    Map { reason: io::Error },
    Lock { reason: io::Error },
    KeepOutOfCoreDumps { reason: io::Error },
    EveryKeyTaken { scans_at_once: NonZeroUsize },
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
            Self::Randomness(error) => write!(formatter, "cannot draw a spill key: {error}"),
        }
    }
}

impl std::error::Error for KeyPagesError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KeySlot(usize);

pub struct KeyPages {
    scans_at_once: NonZeroUsize,
    keys: Mutex<LockedKeys>,
}

struct LockedKeys {
    memory: MmapMut,
    taken: Vec<bool>,
}

impl KeyPages {
    pub fn lock(scans_at_once: NonZeroUsize) -> Result<Arc<Self>, KeyPagesError> {
        let too_many = || KeyPagesError::TooManyScans { scans_at_once };
        let bytes = scans_at_once
            .get()
            .div_ceil(KEYS_PER_PAGE)
            .checked_mul(KEY_PAGE_BYTES)
            .ok_or_else(too_many)?;
        let memory = MmapMut::map_anon(bytes).map_err(|reason| KeyPagesError::Map { reason })?;
        memory
            .lock()
            .map_err(|reason| KeyPagesError::Lock { reason })?;
        keep_out_of_core_dumps(&memory)?;
        Ok(Arc::new(Self {
            scans_at_once,
            keys: Mutex::new(LockedKeys {
                memory,
                taken: vec![false; scans_at_once.get()],
            }),
        }))
    }

    pub fn key_for_a_scan(self: &Arc<Self>) -> Result<ScanKey, KeyPagesError> {
        let mut keys = self.locked_keys();
        let LockedKeys { memory, taken } = &mut *keys;
        let (index, (key, is_taken)) = memory
            .as_chunks_mut::<KEY_BYTES>()
            .0
            .iter_mut()
            .zip(taken.iter_mut())
            .enumerate()
            .find(|(_, (_, is_taken))| !**is_taken)
            .ok_or(KeyPagesError::EveryKeyTaken {
                scans_at_once: self.scans_at_once,
            })?;
        fill_with_random_bytes(key).map_err(KeyPagesError::Randomness)?;
        *is_taken = true;
        drop(keys);
        Ok(ScanKey::new(Arc::clone(self), KeySlot(index)))
    }

    pub(super) fn with_key<T>(
        &self,
        slot: KeySlot,
        use_key: impl FnOnce(&[u8; KEY_BYTES]) -> T,
    ) -> Option<T> {
        let keys = self.locked_keys();
        let key = keys.memory.as_chunks::<KEY_BYTES>().0.get(slot.0)?;
        Some(use_key(key))
    }

    pub(super) fn give_back(&self, slot: KeySlot) {
        let mut keys = self.locked_keys();
        let LockedKeys { memory, taken } = &mut *keys;
        if let Some(key) = memory.as_chunks_mut::<KEY_BYTES>().0.get_mut(slot.0) {
            key.zeroize();
        }
        if let Some(is_taken) = taken.get_mut(slot.0) {
            *is_taken = false;
        }
    }

    fn locked_keys(&self) -> MutexGuard<'_, LockedKeys> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for LockedKeys {
    fn drop(&mut self) {
        self.memory.zeroize();
    }
}

fn keep_out_of_core_dumps(memory: &MmapMut) -> Result<(), KeyPagesError> {
    memory
        .advise(memmap2::Advice::DontDump)
        .map_err(|reason| KeyPagesError::KeepOutOfCoreDumps { reason })
}
