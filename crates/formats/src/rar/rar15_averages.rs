#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Average<const PARTS: u32> {
    parts: u32,
}

impl<const PARTS: u32> Average<PARTS> {
    pub const fn of(whole: u32, parts: u32) -> Self {
        Self {
            parts: whole.saturating_mul(PARTS).saturating_add(parts),
        }
    }

    pub fn take_in(&mut self, item: u32) {
        let with_the_item = self.parts.saturating_add(item);
        self.parts = with_the_item.saturating_sub(with_the_item.checked_div(PARTS).unwrap_or(0));
    }
}
