use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::module::ObjectWindow;
use crate::object::{Object, Regenerable};

pub struct EndedWithZeros<'o> {
    held: Object<'o>,
    zeros: u64,
    held_at: u64,
    accounts: Option<Accounts>,
}

impl<'o> EndedWithZeros<'o> {
    pub const fn new(
        held: Object<'o>,
        held_at: u64,
        zeros: u64,
        accounts: Option<Accounts>,
    ) -> Self {
        Self {
            held,
            zeros,
            held_at,
            accounts,
        }
    }

    fn copy(
        &self,
        offset: u64,
        into: &mut [u8],
        read: impl Fn(&Object<'o>, u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        let wanted = into.length();
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length())
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length(),
            });
        }
        let held_part = usize::try_from(self.held.length().saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(into.len());
        let Some((from_held, zeros)) = into.split_at_mut_checked(held_part) else {
            return Ok(());
        };
        if !from_held.is_empty() {
            read(&self.held, offset, from_held)?;
        }
        zeros.fill(0);
        Ok(())
    }
}

impl Regenerable for EndedWithZeros<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        let mut lies = Box::new(WhereItLies::noted_in(Some(self.accounts.as_ref()?)));
        lies.read_on_from(ObjectWindow {
            offset: self.held_at,
            length: self.held.length(),
        });
        Some(lies)
    }
}

impl ObjectBytes for EndedWithZeros<'_> {
    fn length(&self) -> u64 {
        self.held.length().saturating_add(self.zeros)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.copy(offset, into, ObjectBytes::read_at)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.copy(offset, into, ObjectBytes::read_again_at)
    }
}
