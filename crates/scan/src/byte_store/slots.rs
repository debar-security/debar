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

    pub fn one_more_fits_within(&self, most: u64) -> bool {
        !self.given_back.is_empty() || self.made < most
    }

    pub fn give_back(&mut self, slot: Slot) {
        self.given_back.push(slot);
    }
}
