use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::module::{ObjectWindow, PartBytes};
use crate::object::{Object, Regenerable};

pub fn in_place<'o>(
    file: &Object<'o>,
    window: ObjectWindow,
    accounts: Option<&Accounts>,
) -> PartBytes<'o> {
    let ObjectWindow { offset, length } = window;
    if !file.is_read_from_the_scanned_input()
        && let Some(value) = file.window(offset, length)
    {
        return PartBytes::Regenerable(Box::new(ValueInPlace {
            value,
            window,
            accounts: accounts.cloned(),
        }));
    }
    PartBytes::Window { offset, length }
}

struct ValueInPlace<'o> {
    value: Object<'o>,
    window: ObjectWindow,
    accounts: Option<Accounts>,
}

impl ObjectBytes for ValueInPlace<'_> {
    fn length(&self) -> u64 {
        self.value.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.value.read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.value.read_again_at(offset, into)
    }

    fn start_over(&self) {
        self.value.start_over();
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        self.value.bytes_in_memory()
    }
}

impl Regenerable for ValueInPlace<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        let mut lies = WhereItLies::noted_in(self.accounts.as_ref());
        lies.read_on_from(self.window);
        Some(Box::new(lies))
    }
}
