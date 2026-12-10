const SMALLEST_GROWTH: usize = 64 * 1024;

pub struct History {
    bytes: Vec<u8>,
    reach: usize,
    size: usize,
    next: usize,
    held: usize,
    handed_from: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryNotGrown;

impl History {
    pub fn growing(reach: usize) -> Self {
        Self {
            bytes: Vec::new(),
            reach,
            size: reach.max(1),
            next: 0,
            held: 0,
            handed_from: 0,
        }
    }

    pub fn lent(bytes: Vec<u8>, reach: usize) -> Result<Self, Vec<u8>> {
        if bytes.is_empty() || reach > bytes.len() {
            return Err(bytes);
        }
        Ok(Self {
            bytes,
            reach,
            size: reach.max(1),
            next: 0,
            held: 0,
            handed_from: 0,
        })
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub const fn reach(&self) -> usize {
        self.reach
    }

    pub fn reaches(&self, distance: u32) -> bool {
        usize::try_from(distance).is_ok_and(|distance| distance < self.reach.min(self.held))
    }

    pub const fn forget(&mut self) {
        self.held = 0;
    }

    pub fn last(&self) -> Option<u8> {
        if self.held == 0 {
            return None;
        }
        let at = self
            .next
            .checked_sub(1)
            .unwrap_or(self.size.wrapping_sub(1));
        self.bytes.get(at).copied()
    }

    pub fn back(&self, distance: usize) -> Option<u8> {
        if distance >= self.held {
            return None;
        }
        let at = match self.next.checked_sub(distance) {
            Some(after) if after > 0 => after.wrapping_sub(1),
            _ => self
                .next
                .checked_add(self.size)?
                .checked_sub(1)?
                .checked_sub(distance)?,
        };
        self.bytes.get(at).copied()
    }

    pub fn hand_over(&mut self, output: &mut Vec<u8>) {
        output.extend_from_slice(
            self.bytes
                .get(self.handed_from..self.next)
                .unwrap_or_default(),
        );
        self.handed_from = self.next;
    }

    #[inline]
    pub fn push(&mut self, byte: u8, output: &mut Vec<u8>) -> Result<(), HistoryNotGrown> {
        if let Some(slot) = self.bytes.get_mut(self.next) {
            *slot = byte;
        } else {
            if self.bytes.len() == self.bytes.capacity() {
                self.grow(self.bytes.len().saturating_add(1))?;
            }
            self.bytes.push(byte);
        }
        self.advance(1, output);
        Ok(())
    }

    pub fn extend(
        &mut self,
        mut bytes: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), HistoryNotGrown> {
        while !bytes.is_empty() {
            let run = bytes.len().min(self.size.saturating_sub(self.next));
            let (now, later) = bytes.split_at(run);
            self.write_at_next(now)?;
            self.advance(run, output);
            bytes = later;
        }
        Ok(())
    }

    pub fn copy_match(
        &mut self,
        distance: u32,
        count: usize,
        output: &mut Vec<u8>,
    ) -> Result<(), HistoryNotGrown> {
        let back = usize::try_from(distance)
            .ok()
            .and_then(|distance| distance.checked_add(1))
            .filter(|back| *back <= self.held)
            .ok_or(HistoryNotGrown)?;
        let mut left = count;
        while left > 0 {
            let from = match self.next.checked_sub(back) {
                Some(from) => from,
                None => self
                    .next
                    .checked_add(self.size)
                    .and_then(|end| end.checked_sub(back))
                    .ok_or(HistoryNotGrown)?,
            };
            let run = left
                .min(back)
                .min(self.size.saturating_sub(from))
                .min(self.size.saturating_sub(self.next));
            let source_end = from.checked_add(run).ok_or(HistoryNotGrown)?;
            if source_end > self.bytes.len() {
                return Err(HistoryNotGrown);
            }
            if self.next == self.bytes.len() {
                self.room_for(run)?;
                self.bytes.extend_from_within(from..source_end);
            } else if self.next.saturating_add(run) <= self.bytes.len() {
                self.bytes.copy_within(from..source_end, self.next);
            } else {
                return Err(HistoryNotGrown);
            }
            self.advance(run, output);
            left = left.saturating_sub(run);
        }
        Ok(())
    }

    fn write_at_next(&mut self, bytes: &[u8]) -> Result<(), HistoryNotGrown> {
        if self.next == self.bytes.len() {
            self.room_for(bytes.len())?;
            self.bytes.extend_from_slice(bytes);
            return Ok(());
        }
        let end = self.next.saturating_add(bytes.len());
        let slots = self.bytes.get_mut(self.next..end).ok_or(HistoryNotGrown)?;
        slots.copy_from_slice(bytes);
        Ok(())
    }

    #[inline]
    fn advance(&mut self, count: usize, output: &mut Vec<u8>) {
        self.next = self.next.wrapping_add(count);
        if self.held < self.size {
            self.held = self.held.saturating_add(count).min(self.size);
        }
        if self.next >= self.size {
            self.hand_over(output);
            self.next = 0;
            self.handed_from = 0;
        }
    }

    fn room_for(&mut self, count: usize) -> Result<(), HistoryNotGrown> {
        let wanted = self.bytes.len().saturating_add(count);
        if wanted <= self.bytes.capacity() {
            return Ok(());
        }
        self.grow(wanted)
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self, wanted: usize) -> Result<(), HistoryNotGrown> {
        if wanted > self.size {
            return Err(HistoryNotGrown);
        }
        let capacity = wanted
            .max(self.bytes.capacity().saturating_mul(2))
            .max(SMALLEST_GROWTH)
            .min(self.size);
        self.bytes
            .try_reserve_exact(capacity.saturating_sub(self.bytes.len()))
            .map_err(|_| HistoryNotGrown)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::History;

    fn written(history: &mut History, output: &mut Vec<u8>) -> Vec<u8> {
        history.hand_over(output);
        output.clone()
    }

    #[test]
    fn a_match_reaching_across_the_wrap_copies_what_was_written_before_it() {
        let mut history = History::growing(8);
        let mut output = Vec::new();
        history.extend(b"abcdefg", &mut output).unwrap();
        history.copy_match(5, 6, &mut output).unwrap();
        assert_eq!(written(&mut history, &mut output), b"abcdefgbcdefg");
        assert_eq!(history.last(), Some(b'g'));
        assert_eq!(history.back(0), Some(b'g'));
        assert_eq!(history.back(7), Some(b'f'));
        assert_eq!(history.back(8), None);
    }

    #[test]
    fn a_match_one_byte_back_repeats_that_byte() {
        let mut history = History::growing(4);
        let mut output = Vec::new();
        history.push(b'x', &mut output).unwrap();
        history.copy_match(0, 9, &mut output).unwrap();
        assert_eq!(written(&mut history, &mut output), b"xxxxxxxxxx");
    }

    #[test]
    fn a_forgotten_history_reaches_nothing_until_written_again() {
        let mut history = History::growing(16);
        let mut output = Vec::new();
        history.extend(b"abc", &mut output).unwrap();
        history.forget();
        assert!(!history.reaches(0));
        assert_eq!(history.last(), None);
        assert_eq!(history.back(0), None);
        history.push(b'd', &mut output).unwrap();
        assert_eq!(history.back(0), Some(b'd'));
        assert!(history.copy_match(1, 1, &mut output).is_err());
        assert_eq!(written(&mut history, &mut output), b"abcd");
    }

    #[test]
    fn a_lent_buffer_is_written_in_place_and_handed_over_as_written() {
        let mut history = History::lent(vec![9; 6], 4).unwrap();
        let mut output = Vec::new();
        history.extend(b"ab", &mut output).unwrap();
        history.copy_match(1, 2, &mut output).unwrap();
        assert_eq!(output, b"abab");
        assert_eq!(history.into_bytes(), b"abab\x09\x09");
    }
}
