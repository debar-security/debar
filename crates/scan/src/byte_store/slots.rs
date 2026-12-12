use debar_platform::spill::Slot;

#[derive(Debug, Default)]
pub struct Slots {
    given_back: Vec<Slot>,
    made: u64,
}

impl Slots {
    pub fn take(&mut self) -> Slot {
        if let Some(slot) = self.given_back.pop() {
            return slot;
        }
        let slot = Slot(self.made);
        self.made = self.made.saturating_add(1);
        slot
    }

    pub fn left_within(&self, most: u64) -> u64 {
        u64::try_from(self.given_back.len())
            .unwrap_or(u64::MAX)
            .saturating_add(most.saturating_sub(self.made))
    }

    pub fn give_back(&mut self, slot: Slot) {
        self.given_back.push(slot);
    }
}
