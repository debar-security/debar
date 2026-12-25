use crate::decoder_history::DecoderHistory;

pub struct EarlierOutput {
    ring: DecoderHistory,
    next: usize,
    held: usize,
}

impl EarlierOutput {
    pub const fn kept_in(ring: DecoderHistory) -> Self {
        Self {
            ring,
            next: 0,
            held: 0,
        }
    }

    pub fn keep(&mut self, output: &[u8]) {
        let size = self.ring.len();
        let mut left = output
            .get(output.len().saturating_sub(size)..)
            .unwrap_or_default();
        while !left.is_empty() {
            let (now, later) = left.split_at(left.len().min(size.saturating_sub(self.next)));
            let end = self.next.saturating_add(now.len());
            if let Some(slots) = self.ring.bytes_mut(self.next..end) {
                slots.copy_from_slice(now);
            }
            self.next = if end >= size { 0 } else { end };
            self.held = self.held.saturating_add(now.len()).min(size);
            left = later;
        }
    }

    fn read(&self, back: usize, into: &mut [u8]) {
        let start = if self.next >= back {
            self.next.saturating_sub(back)
        } else {
            self.next
                .saturating_add(self.ring.len())
                .saturating_sub(back)
        };
        let before_the_wrap = into.len().min(self.ring.len().saturating_sub(start));
        let (first, second) = into.split_at_mut(before_the_wrap);
        let end = start.saturating_add(first.len());
        if let Some(bytes) = self.ring.bytes(start..end) {
            first.copy_from_slice(bytes);
        }
        if let Some(bytes) = self.ring.bytes(0..second.len()) {
            second.copy_from_slice(bytes);
        }
    }
}

pub struct Output<'i, 'e> {
    into: &'i mut [u8],
    written: usize,
    earlier: &'e EarlierOutput,
}

impl<'i, 'e> Output<'i, 'e> {
    pub const fn new(into: &'i mut [u8], earlier: &'e EarlierOutput) -> Self {
        Self {
            into,
            written: 0,
            earlier,
        }
    }

    pub const fn written(&self) -> usize {
        self.written
    }

    pub fn room(&mut self) -> &mut [u8] {
        self.into.get_mut(self.written..).unwrap_or_default()
    }

    pub const fn room_left(&self) -> usize {
        self.into.len().saturating_sub(self.written)
    }

    pub const fn wrote(&mut self, bytes: usize) {
        self.written = self.written.saturating_add(bytes);
    }

    pub const fn reaches(&self, distance: usize) -> bool {
        distance > 0 && distance <= self.earlier.held.saturating_add(self.written)
    }

    pub fn repeat(&mut self, distance: usize, count: usize) {
        let from_earlier = distance.saturating_sub(self.written).min(count);
        if from_earlier > 0 {
            let back = distance.saturating_sub(self.written);
            if let Some(slots) = self
                .into
                .get_mut(self.written..self.written.saturating_add(from_earlier))
            {
                self.earlier.read(back, slots);
            }
            self.wrote(from_earlier);
        }
        let count = count.saturating_sub(from_earlier);
        let start = self.written.saturating_sub(distance);
        let end = self.written.saturating_add(count);
        if let Some(window) = self.into.get_mut(start..end) {
            repeat_the_start(window, distance);
            self.wrote(count);
        }
    }
}

fn repeat_the_start(window: &mut [u8], period: usize) {
    let mut filled = period;
    while filled < window.len() {
        let now = filled.min(window.len().saturating_sub(filled));
        window.copy_within(..now, filled);
        filled = filled.saturating_add(now);
    }
}
