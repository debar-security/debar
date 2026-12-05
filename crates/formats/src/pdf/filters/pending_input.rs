pub struct PendingInput {
    bytes: Vec<u8>,
    read: usize,
    #[cfg(test)]
    moved: u64,
}

impl PendingInput {
    pub const fn new() -> Self {
        Self::resuming_within(Vec::new(), 0)
    }

    pub const fn resuming_within(bytes: Vec<u8>, read: usize) -> Self {
        Self {
            bytes,
            read,
            #[cfg(test)]
            moved: 0,
        }
    }

    pub fn unread(&self) -> &[u8] {
        self.bytes.get(self.read..).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.unread().is_empty()
    }

    pub fn len(&self) -> usize {
        self.unread().len()
    }

    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    pub fn written_into(&mut self) -> &mut Vec<u8> {
        &mut self.bytes
    }

    pub fn consume(&mut self, bytes: usize) {
        self.read = self.read.saturating_add(bytes).min(self.bytes.len());
        if self.read == self.bytes.len() {
            self.bytes.clear();
            self.read = 0;
        } else if self.read >= self.bytes.len().saturating_sub(self.read) {
            #[cfg(test)]
            {
                self.moved = self.moved.saturating_add(
                    u64::try_from(self.bytes.len().saturating_sub(self.read)).unwrap_or(u64::MAX),
                );
            }
            self.bytes.drain(..self.read);
            self.read = 0;
        }
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
        self.read = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::PendingInput;

    #[test]
    fn input_read_in_small_steps_moves_no_more_bytes_than_it_reads() {
        const HELD: usize = 16 * 1024 * 1024;
        const STEP: usize = 4 * 1024;
        let mut pending = PendingInput::resuming_within(vec![0u8; HELD], 0);
        let mut read = 0usize;

        while !pending.is_empty() {
            assert_eq!(pending.len(), HELD - read);
            pending.consume(STEP);
            read += STEP;
        }

        assert!(
            pending.moved <= u64::try_from(HELD).unwrap(),
            "{} bytes moved to read {HELD} bytes in steps of {STEP}",
            pending.moved
        );
    }
}
