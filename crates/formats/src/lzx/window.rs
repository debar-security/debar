const SMALLEST_WINDOW_BITS: u16 = 15;
const POSITION_SLOTS_FROM_THE_SMALLEST_WINDOW: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzxWindow {
    bytes: usize,
    position_slots: usize,
}

impl LzxWindow {
    pub fn of(window_bits: u16) -> Option<Self> {
        let index = usize::from(window_bits.checked_sub(SMALLEST_WINDOW_BITS)?);
        let position_slots = *POSITION_SLOTS_FROM_THE_SMALLEST_WINDOW.get(index)?;
        let bytes = 1usize.checked_shl(u32::from(window_bits))?;
        Some(Self {
            bytes,
            position_slots,
        })
    }

    pub const fn bytes(self) -> usize {
        self.bytes
    }

    pub const fn position_slots(self) -> usize {
        self.position_slots
    }
}

#[cfg(test)]
mod tests {
    use super::LzxWindow;

    #[test]
    fn only_windows_of_two_to_the_fifteen_to_twenty_one_bytes_exist() {
        assert_eq!(LzxWindow::of(14), None);
        assert_eq!(LzxWindow::of(22), None);
        assert_eq!(LzxWindow::of(15).map(LzxWindow::bytes), Some(32_768));
        assert_eq!(LzxWindow::of(21).map(LzxWindow::position_slots), Some(50));
    }
}
