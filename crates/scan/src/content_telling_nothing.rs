use std::collections::BTreeMap;

use debar_image::ObjectKind;

use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};

#[cfg(test)]
mod tests;

const MOST_CONTENT_REMEMBERED: usize = 1024;
const BESIDE_AN_ALLOCATION_BYTES: u64 = 16;
pub(crate) const CONTENT_TELLING_NOTHING_REMEMBERED_BYTES: u64 = widened(MOST_CONTENT_REMEMBERED)
    * (ROOM_A_GROWN_LIST_TAKES
        * widened(size_of::<ContentToLookFor>() + size_of::<WhatItsScanLeft>())
        + BESIDE_AN_ALLOCATION_BYTES);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AsItIsRead {
    pub(crate) length: u64,
    pub(crate) kind: ObjectKind,
    pub(crate) its_container_gave_the_kind: bool,
    pub(crate) is_extra_content: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ContentToLookFor {
    pub(crate) read_as: AsItIsRead,
    pub(crate) sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WhatItsScanLeft {
    pub(crate) levels_scanned_inside: u32,
    pub(crate) members_scanned_where_they_start: bool,
}

#[derive(Default)]
pub(crate) struct ContentTellingNothing(BTreeMap<ContentToLookFor, WhatItsScanLeft>);

impl ContentTellingNothing {
    pub(crate) fn holds_any_read_as(&self, read_as: AsItIsRead) -> bool {
        let of = |byte| ContentToLookFor {
            read_as,
            sha256: [byte; 32],
        };
        self.0.range(of(0)..=of(u8::MAX)).next().is_some()
    }

    pub(crate) fn left_by(&self, content: &ContentToLookFor) -> Option<WhatItsScanLeft> {
        self.0.get(content).copied()
    }

    pub(crate) fn has_room(&self) -> bool {
        self.0.len() < MOST_CONTENT_REMEMBERED
    }

    pub(crate) fn remember(&mut self, content: ContentToLookFor, left: WhatItsScanLeft) {
        if self.has_room() {
            self.0.insert(content, left);
        }
    }
}
