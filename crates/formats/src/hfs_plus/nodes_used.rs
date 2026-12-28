use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;

pub const NODES_IN_A_BYTE: u32 = 8;
const NODES_IN_A_WORD: u32 = 64;
const BYTES_IN_A_WORD: u32 = 8;

pub struct NodesUsed {
    words: ChargedList<u64>,
}

impl NodesUsed {
    pub fn none_of(nodes: u32, memory: &BoundedMemory) -> Option<Self> {
        let mut words = ChargedList::within(memory);
        (0..nodes.div_ceil(NODES_IN_A_WORD))
            .all(|_| words.pushed(0))
            .then_some(Self { words })
    }

    fn place_of(node: u32) -> (usize, u64) {
        let word = usize::try_from(node / NODES_IN_A_WORD).unwrap_or(usize::MAX);
        (word, 1u64.wrapping_shl(node % NODES_IN_A_WORD))
    }

    pub fn holds(&self, node: u32) -> bool {
        let (word, bit) = Self::place_of(node);
        self.words
            .as_slice()
            .get(word)
            .is_some_and(|word| word & bit != 0)
    }

    pub fn is_new(&mut self, node: u32) -> bool {
        let (word, bit) = Self::place_of(node);
        let Some(word) = self.words.get_mut(word) else {
            return false;
        };
        let is_new = *word & bit == 0;
        *word |= bit;
        is_new
    }

    pub fn byte_of_a_map(&self, byte: u32) -> u8 {
        let word = usize::try_from(byte / BYTES_IN_A_WORD).unwrap_or(usize::MAX);
        let within = usize::try_from(byte % BYTES_IN_A_WORD).unwrap_or(usize::MAX);
        self.words
            .as_slice()
            .get(word)
            .and_then(|word| word.to_le_bytes().get(within).copied())
            .unwrap_or(0)
            .reverse_bits()
    }
}
