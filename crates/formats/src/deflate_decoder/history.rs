pub const HISTORY_BYTES: usize = 1 << 15;
const MOST_BYTES_A_UNIT_COPIES: usize = 258;
const WINDOW_BYTES: usize = 2 * HISTORY_BYTES + MOST_BYTES_A_UNIT_COPIES;
pub const WINDOW_BYTES_BEFORE_A_SLIDE: usize = WINDOW_BYTES - MOST_BYTES_A_UNIT_COPIES;

pub struct History {
    pub window: Vec<u8>,
    handed_out: usize,
    pub produced: u64,
    before_the_start: BeforeTheStart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeforeTheStart {
    Nothing,
    Zeros,
}

impl History {
    pub const fn empty(before_the_start: BeforeTheStart) -> Self {
        Self {
            window: Vec::new(),
            handed_out: 0,
            produced: 0,
            before_the_start,
        }
    }

    pub fn start(&mut self) {
        self.window = Vec::with_capacity(WINDOW_BYTES);
        if self.before_the_start == BeforeTheStart::Zeros {
            self.window.resize(HISTORY_BYTES, 0);
        }
        self.handed_out = self.window.len();
    }

    pub fn start_again(&mut self) {
        self.window.clear();
        self.handed_out = 0;
        self.produced = 0;
    }

    pub fn reachable(&self) -> u64 {
        self.reachable_after(self.produced)
    }

    pub fn reachable_after(&self, produced: u64) -> u64 {
        match self.before_the_start {
            BeforeTheStart::Nothing => produced.min(as_count(HISTORY_BYTES)),
            BeforeTheStart::Zeros => as_count(HISTORY_BYTES),
        }
    }

    pub fn keep(&mut self, bytes: &[u8], output: &mut Vec<u8>) {
        for piece in bytes.chunks(MOST_BYTES_A_UNIT_COPIES) {
            self.make_room(output);
            self.window.extend_from_slice(piece);
            self.produced = self.produced.saturating_add(as_count(piece.len()));
        }
        self.hand_out(output);
    }

    pub fn copy(&mut self, distance: u32, length: u16) {
        let length = usize::from(length);
        let Some(start) = usize::try_from(distance)
            .ok()
            .and_then(|distance| self.window.len().checked_sub(distance))
        else {
            return;
        };
        let mut copied = 0usize;
        while copied < length {
            let ready = self.window.len().saturating_sub(start);
            let now = length.saturating_sub(copied).min(ready);
            self.window
                .extend_from_within(start..start.saturating_add(now));
            copied = copied.saturating_add(now);
        }
    }

    pub fn make_room(&mut self, output: &mut Vec<u8>) {
        if self.window.len() <= WINDOW_BYTES_BEFORE_A_SLIDE {
            return;
        }
        self.hand_out(output);
        let dropped = self.window.len().saturating_sub(HISTORY_BYTES);
        self.window.drain(..dropped);
        self.handed_out = self.window.len();
    }

    pub fn hand_out(&mut self, output: &mut Vec<u8>) {
        output.extend_from_slice(self.window.get(self.handed_out..).unwrap_or_default());
        self.handed_out = self.window.len();
    }
}

pub fn as_count(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}
