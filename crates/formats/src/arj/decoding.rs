use debar_matching::ByteWork;
use debar_platform::input::InputError;

use crate::object::Object;

const PAID_FOR_AT_ONCE: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    WhereDeclared,
    Broken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoding {
    pub ended: Ended,
    pub packed_bytes_taken: u64,
}

pub struct PaidFor {
    up_to: u64,
}

impl PaidFor {
    pub const fn nothing() -> Self {
        Self { up_to: 0 }
    }

    pub fn one_more_after(
        &mut self,
        produced: u64,
        archive: &Object<'_>,
    ) -> Result<(), InputError> {
        if produced < self.up_to {
            return Ok(());
        }
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, PAID_FOR_AT_ONCE)?;
        self.up_to = produced.saturating_add(PAID_FOR_AT_ONCE);
        Ok(())
    }
}
