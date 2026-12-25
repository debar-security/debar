use std::collections::BTreeSet;

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::ole2::walk::FolderId;

const NAME_HELD_BYTES: u64 = 64;

pub struct ModulesGiven {
    names: BTreeSet<(FolderId, String)>,
    held: GrowingRoom,
}

impl ModulesGiven {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            names: BTreeSet::new(),
            held: memory.growing_room(),
        }
    }

    pub fn note(&mut self, folder: FolderId, name: &str) {
        let module = (folder, name.to_owned());
        let bytes = u64::try_from(name.len()).unwrap_or(u64::MAX);
        if !self.names.contains(&module)
            && self.held.grown_by(NAME_HELD_BYTES.saturating_add(bytes))
        {
            self.names.insert(module);
        }
    }

    pub fn hold(&self, folder: FolderId, name: &str) -> bool {
        self.names.contains(&(folder, name.to_owned()))
    }

    pub fn hold_one_in(&self, folder: FolderId) -> bool {
        self.names
            .range((folder, String::new())..)
            .next()
            .is_some_and(|(of, _)| *of == folder)
    }
}
