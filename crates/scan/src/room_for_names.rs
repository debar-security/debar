use debar_formats::{Accounts, BoundedMemory, GrowingRoom};

pub(crate) struct RoomForNames {
    of_the_accounts: GrowingRoom,
    of_extra_content: GrowingRoom,
}

impl RoomForNames {
    pub(crate) fn within(accounts: &Accounts, extra_content: &BoundedMemory) -> Self {
        Self {
            of_the_accounts: accounts.memory().growing_room(),
            of_extra_content: extra_content.to_read_faster().growing_room(),
        }
    }

    pub(crate) fn admits(&mut self, bytes: u64, units: u64, accounts: &Accounts) -> bool {
        accounts.work().charge_within_the_budget(units).is_ok()
            && (self.of_the_accounts.grown_by(bytes) || self.of_extra_content.grown_by(bytes))
    }
}
