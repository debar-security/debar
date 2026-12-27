use std::collections::BTreeSet;

use crate::accounts::ContentOwed;
use crate::zip::every_statement::{Content, EveryStatement};

const BYTE_VALUES: usize = 256;

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct BorneOut(());

impl BorneOut {
    pub fn settles(self, owed: Option<ContentOwed>) {
        let Self(()) = self;
        if let Some(owed) = owed {
            owed.settled_by_the_scan();
        }
    }
}

pub struct Proof {
    not_proved_yet: BTreeSet<Content>,
    some_never_is: bool,
    checks_told: BTreeSet<u32>,
    bytes_checking_a_password: [bool; BYTE_VALUES],
}

impl Proof {
    pub fn of(every: &EveryStatement) -> Self {
        let mut proof = Self {
            not_proved_yet: BTreeSet::new(),
            some_never_is: false,
            checks_told: BTreeSet::new(),
            bytes_checking_a_password: [false; BYTE_VALUES],
        };
        for told in every.each().iter().chain(every.by_listings()) {
            proof.checks_told.extend(told.check);
            let last_of_its_check = told.check.map(|check| {
                let [.., last] = check.to_le_bytes();
                last
            });
            for byte in told
                .bytes_that_may_check_a_password()
                .into_iter()
                .chain(last_of_its_check)
            {
                if let Some(checks) = proof.bytes_checking_a_password.get_mut(usize::from(byte)) {
                    *checks = true;
                }
            }
        }
        if every.by_listings().is_empty() {
            match every.the_one_content_told() {
                Some(content) => {
                    proof.not_proved_yet.insert(content);
                }
                None => proof.some_never_is = true,
            }
            return proof;
        }
        for told in every.by_listings() {
            let content = told.check.map(|check| Content {
                check,
                length: told.real_size,
            });
            let agreed = content.filter(|content| {
                told.tells_of(*content) && every.each().iter().all(|other| other.tells_of(*content))
            });
            match agreed {
                Some(content) => {
                    proof.not_proved_yet.insert(content);
                }
                None => proof.some_never_is = true,
            }
        }
        proof
    }

    pub fn may_be_a_password_ending_its_header_with(&self, byte: u8) -> bool {
        self.bytes_checking_a_password
            .get(usize::from(byte))
            .is_some_and(|checks| *checks)
    }

    pub fn is_furthered_by(&self, content: Content) -> bool {
        self.not_proved_yet.contains(&content)
    }

    pub fn some_tells_the_check_of(&self, content: Content) -> bool {
        self.checks_told.contains(&content.check)
    }

    pub fn borne_out_with(&mut self, content: Content) -> Option<BorneOut> {
        let is_the_last = self.not_proved_yet.remove(&content) && self.not_proved_yet.is_empty();
        (is_the_last && !self.some_never_is).then_some(BorneOut(()))
    }
}
