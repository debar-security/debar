use debar_matching::WorkMeter;

use crate::lha::stopped::Stopped;
use crate::module::ModuleError;

pub type Take<'t> = dyn FnMut(&[u8]) -> Result<(), ModuleError> + 't;

const BYTES_PAID_FOR_AT_ONCE: u64 = 1024;
const BYTES_FOR_A_UNIT: u64 = 2;
const BYTES_THAT_COST_AS_MUCH_AS_A_COPY: u64 = 6;
const COMMANDS_PAID_FOR_AT_ONCE: u64 = 256;
const BLANK: u8 = b' ';

pub struct SlidingOutput<'w> {
    window: &'w mut [u8],
    at: usize,
    handed_on_up_to: usize,
    left: u64,
    units_for_a_command: u64,
    bytes_paid_for: u64,
    commands_paid_for: u64,
    take: &'w mut Take<'w>,
    work: WorkMeter,
}

impl<'w> SlidingOutput<'w> {
    pub fn of(
        size: u64,
        window: &'w mut [u8],
        units_for_a_command: u64,
        take: &'w mut Take<'w>,
        work: WorkMeter,
    ) -> Self {
        window.fill(BLANK);
        Self {
            window,
            at: 0,
            handed_on_up_to: 0,
            left: size,
            units_for_a_command,
            bytes_paid_for: 0,
            commands_paid_for: 0,
            take,
            work,
        }
    }

    pub const fn is_whole(&self) -> bool {
        self.left == 0
    }

    pub const fn left(&self) -> u64 {
        self.left
    }

    pub fn window_before_the_first_byte(&mut self, holds: &[u8], starts_at: usize) {
        for (slot, byte) in self.window.iter_mut().zip(holds) {
            *slot = *byte;
        }
        self.at = starts_at;
        self.handed_on_up_to = starts_at;
    }

    pub fn one_more_command(&mut self) -> Result<(), Stopped> {
        if let Some(left) = self.commands_paid_for.checked_sub(1) {
            self.commands_paid_for = left;
            return Ok(());
        }
        let commands = self.left.clamp(1, COMMANDS_PAID_FOR_AT_ONCE);
        self.work
            .charge_within_the_budget(commands.saturating_mul(self.units_for_a_command))?;
        self.commands_paid_for = commands.saturating_sub(1);
        Ok(())
    }

    pub fn put(&mut self, byte: u8) -> Result<(), Stopped> {
        self.pay_for(1)?;
        if let Some(slot) = self.window.get_mut(self.at) {
            *slot = byte;
        }
        self.written(1)
    }

    fn pay_for(&mut self, bytes: u64) -> Result<(), Stopped> {
        self.pay_for_the_work_of(bytes)?;
        self.left = self.left.saturating_sub(bytes);
        Ok(())
    }

    fn pay_for_the_work_of(&mut self, bytes: u64) -> Result<(), Stopped> {
        if self.bytes_paid_for < bytes {
            let more = self.left.min(BYTES_PAID_FOR_AT_ONCE.max(bytes));
            self.work
                .charge_within_the_budget(more.div_ceil(BYTES_FOR_A_UNIT))?;
            self.bytes_paid_for = self.bytes_paid_for.saturating_add(more);
        }
        self.bytes_paid_for = self.bytes_paid_for.saturating_sub(bytes);
        Ok(())
    }

    fn written(&mut self, bytes: usize) -> Result<(), Stopped> {
        self.at = self.at.saturating_add(bytes);
        if self.at >= self.window.len() {
            self.handed_on()?;
            self.at = 0;
            self.handed_on_up_to = 0;
        }
        Ok(())
    }

    pub fn copy_from(&mut self, place: usize, length: usize) -> Result<(), Stopped> {
        self.pay_for_the_work_of(BYTES_THAT_COST_AS_MUCH_AS_A_COPY)?;
        let mut from = self.within(place);
        let mut length = length.min(usize::try_from(self.left).unwrap_or(usize::MAX));
        while length > 0 {
            let overlaps = from < self.at;
            let readable = if overlaps { self.at } else { self.window.len() }.saturating_sub(from);
            let run = length
                .min(readable)
                .min(self.window.len().saturating_sub(self.at));
            self.pay_for(u64::try_from(run).unwrap_or(u64::MAX))?;
            self.window
                .copy_within(from..from.saturating_add(run), self.at);
            self.written(run)?;
            let the_copy_repeats = overlaps && self.at > from;
            if !the_copy_repeats {
                from = self.within(from.saturating_add(run));
            }
            length = length.saturating_sub(run);
        }
        Ok(())
    }

    pub fn copy_back(&mut self, distance: usize, length: usize) -> Result<(), Stopped> {
        let place = self
            .at
            .saturating_add(self.window.len())
            .saturating_sub(self.within(distance));
        self.copy_from(place, length)
    }

    pub fn byte_back(&self, distance: usize) -> u8 {
        let place = self
            .at
            .saturating_add(self.window.len())
            .saturating_sub(self.within(distance));
        self.window
            .get(self.within(place))
            .copied()
            .unwrap_or(BLANK)
    }

    pub fn last_bytes_handed_on(&mut self) -> Result<(), Stopped> {
        self.handed_on()?;
        self.handed_on_up_to = self.at;
        Ok(())
    }

    fn handed_on(&mut self) -> Result<(), ModuleError> {
        match self.window.get(self.handed_on_up_to..self.at) {
            Some(bytes) if !bytes.is_empty() => (self.take)(bytes),
            _ => Ok(()),
        }
    }

    const fn within(&self, place: usize) -> usize {
        place & self.window.len().saturating_sub(1)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn written(window: usize, size: u64, write: impl FnOnce(&mut SlidingOutput<'_>)) -> Vec<u8> {
        let mut taken = Vec::new();
        let mut take = |bytes: &[u8]| {
            taken.extend_from_slice(bytes);
            Ok(())
        };
        let mut window = vec![0; window];
        let mut output = SlidingOutput::of(size, &mut window, 1, &mut take, WorkMeter::unlimited());
        write(&mut output);
        output.last_bytes_handed_on().unwrap();
        taken
    }

    #[test]
    fn a_copy_may_reach_what_it_writes_and_what_was_there_before_the_first_byte() {
        let text = written(8, 20, |output| {
            output.put(b'a').unwrap();
            output.put(b'b').unwrap();
            output.copy_back(2, 5).unwrap();
            output.copy_back(8, 3).unwrap();
            output.copy_from(1, 2).unwrap();
        });
        assert_eq!(text, b"abababa abbb");
    }

    #[test]
    fn a_copy_stops_where_the_member_is_whole() {
        let text = written(8, 10, |output| {
            output.put(b'x').unwrap();
            assert!(!output.is_whole());
            output.copy_back(1, 300).unwrap();
            assert!(output.is_whole());
        });
        assert_eq!(text, [b'x'; 10]);
    }

    #[test]
    fn a_copy_that_repeats_goes_on_over_the_end_of_the_window() {
        for window in [4, 8, 16, 32] {
            for distance in 1..=window {
                let start: Vec<u8> = (b'A'..).take(window + 3).collect();
                let text = written(window, 300, |output| {
                    for byte in &start {
                        output.put(*byte).unwrap();
                    }
                    output.copy_back(distance, 290).unwrap();
                });
                let mut expected = start;
                while expected.len() < 300.min(window + 3 + 290) {
                    expected.push(expected[expected.len() - distance]);
                }
                assert_eq!(text, expected, "window {window}, distance {distance}");
            }
        }
    }

    #[test]
    fn a_window_may_start_full_and_be_written_from_its_middle() {
        let text = written(8, 6, |output| {
            output.window_before_the_first_byte(b"12345678", 5);
            output.copy_from(6, 3).unwrap();
            output.copy_from(0, 3).unwrap();
        });
        assert_eq!(text, b"781123");
    }
}
