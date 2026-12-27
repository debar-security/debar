use std::collections::BTreeSet;

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::ole2::stream_bytes::StreamChain;

const PLACE_HELD_BYTES: u64 = 64;

pub struct SourcesRead {
    sources: BTreeSet<(StreamChain, u32)>,
    held: GrowingRoom,
}

impl SourcesRead {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            sources: BTreeSet::new(),
            held: memory.growing_room(),
        }
    }

    pub fn for_the_first_time(&mut self, chain: StreamChain, offset: u32) -> bool {
        !self.sources.contains(&(chain, offset))
            && (!self.held.grown_by(PLACE_HELD_BYTES) || self.sources.insert((chain, offset)))
    }

    pub fn hold_one_of(&self, chain: StreamChain) -> bool {
        self.sources
            .range((chain, 0)..=(chain, u32::MAX))
            .next()
            .is_some()
    }
}
