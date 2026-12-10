use std::error::Error;
use std::fmt;
use std::io::{self, Read};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use debar_platform::input::InputError;

use crate::admission::Admission;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StopReason {
    ShuttingDown,
    ScanWallTime,
}

impl StopReason {
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.in_the_scan_core().name()
    }

    pub(crate) const fn in_the_scan_core(self) -> debar_scan::StopReason {
        match self {
            Self::ShuttingDown => debar_scan::StopReason::ShuttingDown,
            Self::ScanWallTime => debar_scan::StopReason::ScanWallTime,
        }
    }

    const fn from_the_scan_core(reason: debar_scan::StopReason) -> Self {
        match reason {
            debar_scan::StopReason::ShuttingDown => Self::ShuttingDown,
            debar_scan::StopReason::ScanWallTime => Self::ScanWallTime,
        }
    }
}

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
        self.scans.request(reason.in_the_scan_core());
        let admissions: Vec<Arc<Admission>> =
            self.admissions().iter().filter_map(Weak::upgrade).collect();
        for admission in admissions {
            admission.wake_the_waiting();
        }
    }

    #[must_use]
    pub fn requested(&self) -> Option<StopReason> {
        self.scans.requested().map(StopReason::from_the_scan_core)
    }

    pub(crate) const fn checked_between_reads<'stream>(
        &'stream self,
        stream: &'stream mut dyn Read,
    ) -> StreamStoppedBetweenReads<'stream> {
        StreamStoppedBetweenReads { stream, stop: self }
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

pub(crate) struct StreamStoppedBetweenReads<'stream> {
    stream: &'stream mut dyn Read,
    stop: &'stream ScanStop,
}

impl Read for StreamStoppedBetweenReads<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        match self.stop.requested() {
            Some(reason) => Err(io::Error::other(StoppedWhileRead(reason))),
            None => self.stream.read(into),
        }
    }
}

#[derive(Debug)]
struct StoppedWhileRead(StopReason);

impl fmt::Display for StoppedWhileRead {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the stream's reading was stopped: {}",
            self.0.name()
        )
    }
}

impl Error for StoppedWhileRead {}

pub(crate) fn stop_that_ended_the_read(error: &InputError) -> Option<StopReason> {
    let InputError::Unreadable { reason, .. } = error else {
        return None;
    };
    reason
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<StoppedWhileRead>())
        .map(|stopped| stopped.0)
}
