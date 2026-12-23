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
    charged_bytes: u64,
}

impl<'w> SearchedWork<'w> {
    pub(crate) const fn charging(work: &'w WorkMeter) -> Self {
        Self::already_charged(work, 0)
    }

    pub(crate) const fn already_charged(work: &'w WorkMeter, charged_bytes: u64) -> Self {
        Self {
            work,
            charged_bytes,
        }
    }

    pub(crate) const fn charged_to(&self) -> &'w WorkMeter {
        self.work
    }

    pub(crate) const fn charged_bytes(&self) -> u64 {
        self.charged_bytes
    }

    pub(crate) fn searched(&mut self, bytes: usize) -> Result<(), InputError> {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        if bytes == 0 {
            return Ok(());
        }
        self.work
            .charge_bytes_within_the_budget(ByteWork::Searched, bytes)?;
        self.charged_bytes = self.charged_bytes.saturating_add(bytes);
        Ok(())
    }

    pub(crate) fn expression_worked(&self, done: ExpressionWork) -> Result<(), InputError> {
        self.work.charge_expression_within_the_budget(done)
    }

    pub(crate) fn walked(&mut self, bytes: usize, walked: Walked) -> Result<(), InputError> {
        self.searched(bytes)?;
        self.work
            .charge_expression_within_the_budget(ExpressionWork::Walked(walked))
    }

    pub(crate) fn settled(mut self, from: usize, searched_to: usize) -> Result<(), InputError> {
        let least_bytes =
            least_units_searching(from, searched_to).saturating_mul(BYTES_SEARCHED_PER_WORK_UNIT);
        let unpaid = least_bytes.saturating_sub(self.charged_bytes);
        self.searched(usize::try_from(unpaid).unwrap_or(usize::MAX))
    }
}
