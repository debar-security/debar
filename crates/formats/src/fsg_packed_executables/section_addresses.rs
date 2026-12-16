use crate::packed_executables::rebuilt_executable::MOST_REBUILT_SECTIONS;

const ADDRESSES_KEPT: usize = MOST_REBUILT_SECTIONS.saturating_add(1);

pub struct SectionAddresses {
    kept: Vec<u32>,
    count: usize,
}

impl SectionAddresses {
    pub fn starting_at(first: u32) -> Self {
        Self {
            kept: vec![first],
            count: 1,
        }
    }

    pub fn push(&mut self, address: u32) {
        self.count = self.count.saturating_add(1);
        if self.kept.len() < ADDRESSES_KEPT {
            self.kept.push(address);
        }
    }

    pub const fn count(&self) -> usize {
        self.count
    }

    pub fn too_many_to_rebuild(&self) -> bool {
        self.count > self.kept.len()
    }

    pub fn address(&self, index: usize) -> Option<u32> {
        self.kept.get(index).copied()
    }
}
