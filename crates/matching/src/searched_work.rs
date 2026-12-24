use debar_platform::input::InputError;

use crate::work_meter::{ByteWork, ExpressionWork, Walked, WorkMeter};

const BYTES_SEARCHED_PER_WORK_UNIT: u64 = 256;

pub(crate) fn searched_whole_within_one_step(subject_bytes: usize) -> bool {
    let forward_and_back = u64::try_from(subject_bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(2);
    forward_and_back <= ByteWork::Searched.most_bytes_charged_at_once()
}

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
    charges_each_step: bool,
}

impl<'w> SearchedWork<'w> {
    pub(crate) const fn charging(work: &'w WorkMeter) -> Self {
        Self::already_charged(work, 0)
    }

    pub(crate) const fn already_charged(work: &'w WorkMeter, charged_bytes: u64) -> Self {
        Self {
            work,
            charged_bytes,
            charges_each_step: false,
        }
    }

    pub(crate) const fn charging_each_step(work: &'w WorkMeter) -> Self {
        Self {
            work,
            charged_bytes: 0,
            charges_each_step: true,
        }
    }

    pub(crate) fn charged_by_the_step(&self) -> Option<&'w WorkMeter> {
        self.charges_each_step.then_some(self.work)
    }

    pub(crate) fn walked(&mut self, bytes: usize, walked: Walked) -> Result<(), InputError> {
        self.searched(bytes)?;
        match self.charged_by_the_step() {
            Some(work) => work.charge_expression_within_the_budget(ExpressionWork::Walked(walked)),
            None => Ok(()),
        }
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

    pub(crate) fn settled(mut self, from: usize, searched_to: usize) -> Result<(), InputError> {
        let least_bytes =
            least_units_searching(from, searched_to).saturating_mul(BYTES_SEARCHED_PER_WORK_UNIT);
        let unpaid = least_bytes.saturating_sub(self.charged_bytes);
        self.searched(usize::try_from(unpaid).unwrap_or(usize::MAX))
    }
}
