#[derive(Default)]
pub struct FirstPartStarts {
    by_slot: Vec<u64>,
}

impl FirstPartStarts {
    pub fn record(&mut self, slot: usize, start: u64) {
        if let Some(held) = self.by_slot.get_mut(slot) {
            *held = start;
        } else if slot == self.by_slot.len() {
            self.by_slot.push(start);
        }
    }

    pub fn put_first(&mut self, slot: usize) {
        if slot < self.by_slot.len() {
            self.by_slot.swap(0, slot);
        }
    }

    pub fn held(&self) -> Vec<u64> {
        self.by_slot.clone()
    }

    pub fn first(&self) -> Option<u64> {
        self.by_slot.first().copied()
    }
}
