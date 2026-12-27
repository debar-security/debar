use std::collections::BTreeSet;

use debar_image::ObjectKind;

use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};

#[cfg(test)]
mod tests;

const MOST_BYTES_REMEMBERED: usize = 1024;
const MOST_KINDS_AROUND_REMEMBERED: usize = 32;
const BESIDE_AN_ALLOCATION_BYTES: u64 = 16;
pub(crate) const BYTES_HOLDING_NOTHING_REMEMBERED_BYTES: u64 = widened(MOST_BYTES_REMEMBERED)
    * (ROOM_A_GROWN_LIST_TAKES
        * widened(
            size_of::<AsASignatureSeesThem>()
                + MOST_KINDS_AROUND_REMEMBERED * size_of::<ObjectKind>(),
        )
        + BESIDE_AN_ALLOCATION_BYTES);
pub(crate) const UNITS_TO_LOOK_UP: u64 = 24;
pub(crate) const UNITS_TO_PASS_OVER: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AsASignatureSeesThem {
    pub(crate) sha256: [u8; 32],
    pub(crate) length: u64,
    pub(crate) kind: ObjectKind,
    pub(crate) kinds_around: Vec<ObjectKind>,
    pub(crate) hooks_reached_as: Option<ObjectKind>,
    pub(crate) is_extra_content: bool,
}

#[derive(Default)]
pub(crate) struct BytesHoldingNothing(BTreeSet<AsASignatureSeesThem>);

impl BytesHoldingNothing {
    pub(crate) fn include(&self, bytes: &AsASignatureSeesThem) -> bool {
        self.0.contains(bytes)
    }

    pub(crate) fn remember(&mut self, bytes: AsASignatureSeesThem) {
        if self.0.len() < MOST_BYTES_REMEMBERED
            && bytes.kinds_around.len() <= MOST_KINDS_AROUND_REMEMBERED
        {
            self.0.insert(bytes);
        }
    }
}
