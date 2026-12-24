const WINDOW_BITS: std::ops::RangeInclusive<u16> = 10..=21;
const POSITION_SLOTS_FOR_A_BIT: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantumWindow {
    bits: u16,
}

impl QuantumWindow {
    pub fn of(window_bits: u16) -> Option<Self> {
        WINDOW_BITS
            .contains(&window_bits)
            .then_some(Self { bits: window_bits })
    }

    pub fn bytes(self) -> usize {
        1usize.checked_shl(u32::from(self.bits)).unwrap_or(0)
    }

    pub fn position_slots(self) -> usize {
        usize::from(self.bits).saturating_mul(POSITION_SLOTS_FOR_A_BIT)
    }

    pub fn start_holding(self, position: u64) -> u64 {
        position & !self.position_mask()
    }

    pub fn end_at_or_after(self, position: u64) -> u64 {
        self.start_holding(position.saturating_add(self.position_mask()))
    }

    pub fn place_of(self, position: u64) -> usize {
        usize::try_from(position & self.position_mask()).unwrap_or(0)
    }

    fn position_mask(self) -> u64 {
        u64::try_from(self.bytes().saturating_sub(1)).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::QuantumWindow;

    #[test]
    fn only_windows_of_two_to_the_tenth_to_twenty_first_bytes_exist() {
        assert_eq!(QuantumWindow::of(9), None);
        assert_eq!(QuantumWindow::of(22), None);
        assert_eq!(QuantumWindow::of(10).map(QuantumWindow::bytes), Some(1024));
        assert_eq!(
            QuantumWindow::of(21).map(QuantumWindow::position_slots),
            Some(42)
        );
    }

    #[test]
    fn a_position_lies_between_the_window_starts_around_it() {
        let window = QuantumWindow::of(10).unwrap();
        assert_eq!(window.start_holding(2047), 1024);
        assert_eq!(window.start_holding(2048), 2048);
        assert_eq!(window.end_at_or_after(2048), 2048);
        assert_eq!(window.end_at_or_after(2049), 3072);
        assert_eq!(window.place_of(2049), 1);
    }
}
