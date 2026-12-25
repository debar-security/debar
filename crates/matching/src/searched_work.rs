use std::cell::Cell;
use std::future::poll_fn;
use std::task::Poll;

use debar_platform::input::InputError;

use crate::work_meter::{ByteWork, ExpressionWork, Walked, WorkMeter};

const BYTES_SEARCHED_PER_WORK_UNIT: u64 = 256;

pub(crate) fn units_searching(from: usize, searched_to: usize) -> u64 {
    u64::try_from(searched_to.saturating_sub(from))
        .unwrap_or(u64::MAX)
        .div_ceil(BYTES_SEARCHED_PER_WORK_UNIT)
}

fn least_units_searching(from: usize, searched_to: usize) -> u64 {
    units_searching(from, searched_to).max(1)
}

pub(crate) struct SearchedWork<'w> {
    work: &'w WorkMeter,
    charged_bytes: Cell<u64>,
    charged_parts: Cell<u64>,
    turn_ends_at: Cell<u64>,
}

impl<'w> SearchedWork<'w> {
    pub(crate) const fn charging(work: &'w WorkMeter) -> Self {
        Self::already_charged(work, 0)
    }

    pub(crate) const fn already_charged(work: &'w WorkMeter, charged_bytes: u64) -> Self {
        Self {
            work,
            charged_bytes: Cell::new(charged_bytes),
            charged_parts: Cell::new(0),
            turn_ends_at: Cell::new(u64::MAX),
        }
    }

    pub(crate) const fn charged_bytes(&self) -> u64 {
        self.charged_bytes.get()
    }

    pub(crate) const fn charged_parts(&self) -> u64 {
        self.charged_parts.get()
    }

    pub(crate) fn turn_ends_at(&self, turn_ends_at: u64) {
        self.turn_ends_at.set(turn_ends_at);
    }

    pub(crate) const fn end_of_the_turn(&self) -> u64 {
        self.turn_ends_at.get()
    }

    pub(crate) fn turn_ends_here(&self) {
        self.turn_ends_at.set(0);
    }

    pub(crate) const fn turn_is_over(&self) -> bool {
        self.charged_parts.get() > self.turn_ends_at.get()
    }

    pub(crate) async fn next_turn(&self) {
        poll_fn(|_| {
            if self.turn_is_over() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }

    pub(crate) fn searched(&self, bytes: usize) -> Result<(), InputError> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        if bytes == 0 {
            return Ok(());
        }
        self.work
            .charge_bytes_within_the_budget(ByteWork::Searched, bytes)?;
        self.charged_bytes
            .set(self.charged_bytes.get().saturating_add(bytes));
        Ok(())
    }

    pub(crate) fn expression_worked(&self, done: ExpressionWork) -> Result<(), InputError> {
        self.charged_parts
            .set(self.charged_parts.get().saturating_add(done.parts()));
        self.work.charge_expression_within_the_budget(done)
    }

    pub(crate) fn walked(&self, bytes: usize, walked: Walked) -> Result<(), InputError> {
        self.searched(bytes)?;
        self.expression_worked(ExpressionWork::Walked(walked))
    }

    pub(crate) fn settled(self, from: usize, searched_to: usize) -> Result<(), InputError> {
        let least_bytes =
            least_units_searching(from, searched_to).saturating_mul(BYTES_SEARCHED_PER_WORK_UNIT);
        let unpaid = least_bytes.saturating_sub(self.charged_bytes.get());
        self.searched(usize::try_from(unpaid).unwrap_or(usize::MAX))
    }
}
