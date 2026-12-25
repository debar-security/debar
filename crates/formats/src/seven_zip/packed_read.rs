use crate::accounts::{Accounts, DecodedRun, DecodingEnd, WhereItLies};
use crate::module::ObjectWindow;

#[must_use]
pub struct PackedRead {
    windows: Vec<ObjectWindow>,
    ended: DecodingEnd,
}

impl PackedRead {
    pub const fn new(windows: Vec<ObjectWindow>, ended: DecodingEnd) -> Self {
        Self { windows, ended }
    }

    pub fn counted_in(self, accounts: &Accounts) {
        for window in self.windows {
            accounts.scanned_window(window);
        }
        if self.ended == DecodingEnd::BeforeIt {
            accounts.a_decoding_ended_early();
        }
    }

    pub fn counted_by_the_windows_of_its_files(self, accounts: &Accounts) {
        Self::new(Vec::new(), self.ended).counted_in(accounts);
    }

    pub fn decoded_to(self, run: &DecodedRun, accounts: Option<&Accounts>) {
        let mut lies = WhereItLies::noted_in(accounts);
        for window in self.windows {
            lies.read_on_from(window);
        }
        run.was_decoded_from(lies, self.ended);
    }
}
