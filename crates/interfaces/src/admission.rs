use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use debar_platform::threads::ThreadCount;
use debar_scan::StopReason;

use crate::scan_stop::ScanStop;

pub(crate) struct Admission {
    scans_at_once: usize,
    queue: Mutex<Queue>,
    turn_may_have_come: Condvar,
}

struct Queue {
    free_permits: usize,
    next_arrival: u64,
    waiting: VecDeque<u64>,
}

pub(crate) struct Admitted<'admission> {
    admission: &'admission Admission,
}

impl Admission {
    pub(crate) fn for_scans_at_once(scans_at_once: ThreadCount) -> Arc<Self> {
        Arc::new(Self {
            scans_at_once: scans_at_once.get(),
            queue: Mutex::new(Queue {
                free_permits: scans_at_once.get(),
                next_arrival: 0,
                waiting: VecDeque::new(),
            }),
            turn_may_have_come: Condvar::new(),
        })
    }

    pub(crate) fn admit_unless_stopped(
        &self,
        stop: Option<&ScanStop>,
    ) -> Result<Admitted<'_>, StopReason> {
        let mut queue = self.locked();
        let arrival = queue.next_arrival;
        queue.next_arrival = queue.next_arrival.wrapping_add(1);
        queue.waiting.push_back(arrival);
        loop {
            if let Some(reason) = stop.and_then(ScanStop::requested) {
                queue.waiting.retain(|waiting| *waiting != arrival);
                drop(queue);
                self.turn_may_have_come.notify_all();
                return Err(reason);
            }
            if queue.free_permits > 0 && queue.waiting.front() == Some(&arrival) {
                queue.waiting.pop_front();
                queue.free_permits = queue.free_permits.saturating_sub(1);
                drop(queue);
                self.turn_may_have_come.notify_all();
                return Ok(Admitted { admission: self });
            }
            queue = self
                .turn_may_have_come
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(crate) fn scans_waiting(&self) -> usize {
        self.locked().waiting.len()
    }

    pub(crate) fn scans_running(&self) -> usize {
        self.scans_at_once
            .saturating_sub(self.locked().free_permits)
    }

    pub(crate) fn wake_the_waiting(&self) {
        drop(self.locked());
        self.turn_may_have_come.notify_all();
    }

    fn locked(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Admitted<'_> {
    fn drop(&mut self) {
        let mut queue = self.admission.locked();
        queue.free_permits = queue.free_permits.saturating_add(1);
        drop(queue);
        self.admission.turn_may_have_come.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use debar_platform::threads::ThreadCount;
    use debar_scan::StopReason;

    use super::Admission;
    use crate::scan_stop::ScanStop;

    #[test]
    fn a_scan_already_stopped_is_never_admitted_and_leaves_no_place_waiting() {
        let admission = Admission::for_scans_at_once(ThreadCount::ONE);
        let stop = ScanStop::new();
        stop.request(StopReason::ScanWallTime);
        assert_eq!(
            admission.admit_unless_stopped(Some(&stop)).err(),
            Some(StopReason::ScanWallTime)
        );
        assert_eq!(admission.scans_waiting(), 0);
        assert!(admission.admit_unless_stopped(None).is_ok());
    }
}
