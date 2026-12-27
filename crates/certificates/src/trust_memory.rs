use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use debar_platform::memory_bounds::{BoundedMemory, ChargedRoom, GrowingRoom};

const CHECK_IDENTITY_LENGTH: usize = 32;
const LEAST_SHARE_OF_A_TREE_NODE_IN_USE: usize = 3;
const BYTES_A_REMEMBERED_CHECK_TAKES: usize =
    LEAST_SHARE_OF_A_TREE_NODE_IN_USE * size_of::<(CheckIdentity, bool)>();

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CheckIdentity(pub [u8; CHECK_IDENTITY_LENGTH]);

#[derive(Debug, Clone)]
pub struct TrustMemory {
    judgements: BoundedMemory,
    checks: Rc<RefCell<RememberedChecks>>,
}

#[derive(Debug)]
struct RememberedChecks {
    verified: BTreeMap<CheckIdentity, bool>,
    room: GrowingRoom,
}

impl RememberedChecks {
    fn forget(&mut self) {
        self.verified.clear();
        self.room.shrunk_to(0);
    }
}

impl TrustMemory {
    #[must_use]
    pub fn bounded_by(most: Option<u64>) -> Self {
        let judgements = BoundedMemory::bounded_by(most);
        let room = judgements.growing_room();
        Self {
            judgements,
            checks: Rc::new(RefCell::new(RememberedChecks {
                verified: BTreeMap::new(),
                room,
            })),
        }
    }

    #[must_use]
    pub fn held(&self) -> u64 {
        self.judgements.held()
    }

    #[must_use]
    pub fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        self.judgements.room_for(bytes).or_else(|| {
            self.checks.borrow_mut().forget();
            self.judgements.room_for(bytes)
        })
    }

    pub(crate) fn remembered(&self, check: CheckIdentity) -> Option<bool> {
        self.checks.borrow().verified.get(&check).copied()
    }

    pub(crate) fn remember(&self, check: CheckIdentity, verified: bool) {
        let bytes = u64::try_from(BYTES_A_REMEMBERED_CHECK_TAKES).unwrap_or(u64::MAX);
        let mut checks = self.checks.borrow_mut();
        if !checks.room.grown_by(bytes) {
            checks.forget();
            if !checks.room.grown_by(bytes) {
                return;
            }
        }
        checks.verified.insert(check, verified);
    }
}
