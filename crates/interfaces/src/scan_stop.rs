use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use debar_scan::StopReason;

use crate::admission::Admission;

#[derive(Clone, Default)]
pub struct ScanStop {
    scans: debar_scan::ScanStop,
    admissions_waited_in: Arc<Mutex<Vec<Weak<Admission>>>>,
}

impl ScanStop {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request(&self, reason: StopReason) {
        self.scans.request(reason);
        let admissions: Vec<Arc<Admission>> =
            self.admissions().iter().filter_map(Weak::upgrade).collect();
        for admission in admissions {
            admission.wake_the_waiting();
        }
    }

    #[must_use]
    pub fn requested(&self) -> Option<StopReason> {
        self.scans.requested()
    }

    pub(crate) const fn for_the_scan_core(&self) -> &debar_scan::ScanStop {
        &self.scans
    }

    pub(crate) fn wakes(&self, admission: &Arc<Admission>) {
        let mut admissions = self.admissions();
        admissions.retain(|known| known.strong_count() > 0);
        if !admissions
            .iter()
            .any(|known| std::ptr::eq(known.as_ptr(), Arc::as_ptr(admission)))
        {
            admissions.push(Arc::downgrade(admission));
        }
    }

    fn admissions(&self) -> std::sync::MutexGuard<'_, Vec<Weak<Admission>>> {
        self.admissions_waited_in
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for ScanStop {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScanStop")
            .field("requested", &self.requested())
            .finish_non_exhaustive()
    }
}
