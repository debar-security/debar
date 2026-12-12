use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use debar_platform::threads::ThreadCount;

pub(crate) struct ScanPermits {
    free: Mutex<usize>,
    released: Condvar,
}

impl ScanPermits {
    pub(crate) fn for_scans_at_once(scans_at_once: ThreadCount) -> Self {
        Self {
            free: Mutex::new(scans_at_once.get()),
            released: Condvar::new(),
        }
    }

    pub(crate) fn holding_one<T>(&self, scan: impl FnOnce() -> T) -> T {
        let _held = self.take_one();
        scan()
    }

    fn take_one(&self) -> HeldPermit<'_> {
        let mut free = self
            .released
            .wait_while(self.free_count(), |free| *free == 0)
            .unwrap_or_else(PoisonError::into_inner);
        *free = free.saturating_sub(1);
        HeldPermit { permits: self }
    }

    fn free_count(&self) -> MutexGuard<'_, usize> {
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct HeldPermit<'permits> {
    permits: &'permits ScanPermits,
}

impl Drop for HeldPermit<'_> {
    fn drop(&mut self) {
        let mut free = self.permits.free_count();
        *free = free.saturating_add(1);
        self.permits.released.notify_one();
    }
}
