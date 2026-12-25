use std::collections::BTreeSet;

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::ole2::performance_cache::ModuleAt;
use crate::ole2::stream_bytes::StreamChain;

const PLACE_HELD_BYTES: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MacrosOf {
    CompiledProject,
    WordBasic,
}

pub struct MacrosLookedFor {
    whole_streams: BTreeSet<(MacrosOf, StreamChain)>,
    modules: BTreeSet<ModuleAt>,
    sources: BTreeSet<(StreamChain, u32)>,
    held: GrowingRoom,
    memory: BoundedMemory,
}

impl MacrosLookedFor {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            whole_streams: BTreeSet::new(),
            modules: BTreeSet::new(),
            sources: BTreeSet::new(),
            held: memory.growing_room(),
            memory: memory.clone(),
        }
    }

    pub fn in_another_folder(&mut self) {
        if !self.whole_streams.is_empty() || self.held.charged() > 0 {
            *self = Self::within(&self.memory);
        }
    }

    pub fn a_whole_stream_for_the_first_time(
        &mut self,
        macros: MacrosOf,
        chain: StreamChain,
    ) -> bool {
        !self.whole_streams.contains(&(macros, chain))
            && (!self.held.grown_by(PLACE_HELD_BYTES) || self.whole_streams.insert((macros, chain)))
    }

    pub fn a_module_for_the_first_time(&mut self, module: &ModuleAt) -> bool {
        !self.modules.contains(module)
            && (!self
                .held
                .grown_by(PLACE_HELD_BYTES.saturating_add(module.name_bytes()))
                || self.modules.insert(module.clone()))
    }

    pub fn a_source_for_the_first_time(&mut self, chain: StreamChain, offset: u32) -> bool {
        !self.sources.contains(&(chain, offset))
            && (!self.held.grown_by(PLACE_HELD_BYTES) || self.sources.insert((chain, offset)))
    }
}
