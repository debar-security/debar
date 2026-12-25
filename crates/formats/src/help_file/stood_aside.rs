use std::collections::BTreeMap;

use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::lzx::LzxStanding;

const HELD_FOR_ONE: u64 = 128;
const PARTS_OF_WHAT_IS_DECODED_TO_BE_WELL_PAST_IT: u64 = 4;
const DECODER_MEMORY_FOR_EACH_BYTE_HELD: u64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reached {
    pub decoded: u64,
    pub interval: u64,
}

impl Reached {
    fn is_well_past(self, other: Self) -> bool {
        let further = other
            .decoded
            .checked_div(PARTS_OF_WHAT_IS_DECODED_TO_BE_WELL_PAST_IT)
            .unwrap_or(0);
        self.decoded > other.decoded.saturating_add(further)
    }
}

#[derive(Default)]
pub struct StoodAside {
    furthest_last: BTreeMap<Reached, (LzxStanding, HistoryCharged)>,
    held: u64,
}

impl StoodAside {
    pub fn put(&mut self, reached: Reached, standing: LzxStanding, memory: &DecoderMemory) {
        let bytes = standing.bytes_held().saturating_add(HELD_FOR_ONE);
        loop {
            let within = self.held.saturating_add(bytes)
                <= memory.held_at_most() / DECODER_MEMORY_FOR_EACH_BYTE_HELD;
            if within && let Ok(charged) = memory.charged(bytes) {
                self.held = self.held.saturating_add(bytes);
                self.furthest_last.insert(reached, (standing, charged));
                return;
            }
            let least = self
                .furthest_last
                .first_key_value()
                .map(|(least, _)| *least);
            let Some(least) = least.filter(|least| reached.is_well_past(*least)) else {
                return;
            };
            self.take(least);
        }
    }

    pub fn take(&mut self, reached: Reached) -> Option<LzxStanding> {
        let (standing, charged) = self.furthest_last.remove(&reached)?;
        self.held = self.held.saturating_sub(charged.bytes());
        Some(standing)
    }

    pub fn give_up_all(&mut self) {
        *self = Self::default();
    }
}
