use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use crate::scan_stop::{ScanStop, StopReason};
use debar_platform::process::FreedMemory;
use debar_platform::threads::ThreadCount;

pub(crate) struct Admission {
    scans_at_once: ThreadCount,
    memory_budget: Option<u64>,
    freed_memory: Option<FreedMemory>,
    queue: Mutex<Queue>,
    turn_may_have_come: Condvar,
}

struct Queue {
    free_permits: usize,
    memory_left: Option<u64>,
    next_arrival: u64,
    waiting: VecDeque<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdmittedPeak(u64);

impl AdmittedPeak {
    pub(crate) fn within(peak: u64, memory_budget: Option<u64>) -> Option<Self> {
        match memory_budget {
            Some(budget) if peak > budget => None,
            Some(_) | None => Some(Self(peak)),
        }
    }
}

pub(crate) struct Admitted<'admission> {
    admission: &'admission Admission,
    peak: AdmittedPeak,
}

impl Admission {
    pub(crate) fn for_scans_at_once(
        scans_at_once: ThreadCount,
        memory_budget: Option<u64>,
        freed_memory: Option<FreedMemory>,
    ) -> Arc<Self> {
        Arc::new(Self {
            scans_at_once,
            memory_budget,
            freed_memory,
            queue: Mutex::new(Queue {
                free_permits: scans_at_once.get(),
                memory_left: memory_budget,
                next_arrival: 0,
                waiting: VecDeque::new(),
            }),
            turn_may_have_come: Condvar::new(),
        })
    }

    pub(crate) fn most_admitted_at_once(&self, peak: AdmittedPeak) -> ThreadCount {
        self.memory_budget
            .and_then(|budget| budget.checked_div(peak.0))
            .and_then(|held| usize::try_from(held).ok())
            .and_then(ThreadCount::new)
            .map_or(self.scans_at_once, |held| held.min(self.scans_at_once))
    }

    pub(crate) fn admit_unless_stopped(
        &self,
        stop: Option<&ScanStop>,
        peak: AdmittedPeak,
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
            if queue.waiting.front() == Some(&arrival) && queue.has_room_for(peak) {
                queue.waiting.pop_front();
                queue.free_permits = queue.free_permits.saturating_sub(1);
                queue.memory_left = queue.memory_left.map(|left| left.saturating_sub(peak.0));
                drop(queue);
                self.turn_may_have_come.notify_all();
                return Ok(Admitted {
                    admission: self,
                    peak,
                });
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
            .get()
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

impl Queue {
    fn has_room_for(&self, peak: AdmittedPeak) -> bool {
        self.free_permits > 0 && self.memory_left.is_none_or(|left| peak.0 <= left)
    }
}

impl Drop for Admitted<'_> {
    fn drop(&mut self) {
        if let Some(freed_memory) = &self.admission.freed_memory {
            freed_memory.give_back_what_is_kept_past_the_bound();
        }
        let mut queue = self.admission.locked();
        queue.free_permits = queue.free_permits.saturating_add(1);
        queue.memory_left = queue
            .memory_left
            .map(|left| left.saturating_add(self.peak.0));
        drop(queue);
        self.admission.turn_may_have_come.notify_all();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{Admission, AdmittedPeak};
    use crate::scan_stop::{ScanStop, StopReason};
    use debar_platform::threads::ThreadCount;

    const NO_MEMORY_BUDGET: Option<u64> = None;

    fn peak(bytes: u64, budget: Option<u64>) -> AdmittedPeak {
        AdmittedPeak::within(bytes, budget).unwrap()
    }

    #[test]
    fn a_scan_already_stopped_is_never_admitted_and_leaves_no_place_waiting() {
        let admission = Admission::for_scans_at_once(ThreadCount::ONE, NO_MEMORY_BUDGET, None);
        let stop = ScanStop::new();
        stop.request(StopReason::ScanWallTime);
        assert_eq!(
            admission
                .admit_unless_stopped(Some(&stop), peak(1, NO_MEMORY_BUDGET))
                .err(),
            Some(StopReason::ScanWallTime)
        );
        assert_eq!(admission.scans_waiting(), 0);
        assert!(
            admission
                .admit_unless_stopped(None, peak(1, NO_MEMORY_BUDGET))
                .is_ok()
        );
    }

    #[test]
    fn a_peak_past_the_whole_budget_is_never_made_admissible() {
        assert_eq!(AdmittedPeak::within(11, Some(10)), None);
        assert!(AdmittedPeak::within(10, Some(10)).is_some());
        assert!(AdmittedPeak::within(u64::MAX, NO_MEMORY_BUDGET).is_some());
    }

    #[test]
    fn no_more_scans_are_worth_a_thread_than_can_be_admitted_at_once() {
        let four = ThreadCount::new(4).unwrap();
        for (budget, bytes, admitted) in [
            (Some(10), 3, 3),
            (Some(10), 10, 1),
            (Some(10), 1, 4),
            (NO_MEMORY_BUDGET, u64::MAX, 4),
        ] {
            let admission = Admission::for_scans_at_once(four, budget, None);
            assert_eq!(
                admission.most_admitted_at_once(peak(bytes, budget)).get(),
                admitted,
                "{bytes} of {budget:?}"
            );
        }
    }

    #[test]
    fn scans_run_together_only_while_their_peaks_fit_the_budget_and_give_it_back_when_they_end() {
        let budget = Some(10);
        let admission = Admission::for_scans_at_once(ThreadCount::new(4).unwrap(), budget, None);
        let first = admission
            .admit_unless_stopped(None, peak(6, budget))
            .unwrap();
        let second = admission
            .admit_unless_stopped(None, peak(4, budget))
            .unwrap();
        assert_eq!(admission.scans_running(), 2);
        assert!(!admission.locked().has_room_for(peak(1, budget)));
        drop(first);
        assert!(admission.locked().has_room_for(peak(6, budget)));
        assert!(!admission.locked().has_room_for(peak(7, budget)));
        drop(second);
        assert!(admission.locked().has_room_for(peak(10, budget)));
    }
}
