const MOST_DIFFERENT_NAMES: usize = 256;

#[derive(Default)]
pub struct DifferentNames {
    in_order: Vec<Vec<u8>>,
}

impl DifferentNames {
    pub fn units_to_look_one_up(&self) -> u64 {
        u64::from(
            self.in_order
                .len()
                .checked_ilog2()
                .map_or(1, |halvings| halvings.saturating_add(2)),
        )
    }

    pub fn have_room_for(&mut self, name: &[u8]) -> bool {
        let Err(place) = self
            .in_order
            .binary_search_by(|known| known.as_slice().cmp(name))
        else {
            return true;
        };
        if self.in_order.len() >= MOST_DIFFERENT_NAMES {
            return false;
        }
        self.in_order.insert(place, name.to_vec());
        true
    }
}
