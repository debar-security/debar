use crate::held_bytes::bytes_held_by;

pub const HISTORY_BYTES: usize = 1 << 15;
const MOST_BYTES_A_UNIT_COPIES: usize = 258;
const WINDOW_BYTES: usize = 2 * HISTORY_BYTES + MOST_BYTES_A_UNIT_COPIES;
pub const WINDOW_BYTES_BEFORE_A_SLIDE: usize = WINDOW_BYTES - MOST_BYTES_A_UNIT_COPIES;

#[derive(Clone, Default)]
pub struct WindowLeft {
    bytes: Vec<u8>,
}

impl WindowLeft {
    #[must_use]
    pub fn bytes_held(&self) -> u64 {
        bytes_held_by(&self.bytes)
    }
}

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
    WhatOtherStreamsLeft,
}

impl History {
    pub fn following(window: &WindowLeft) -> Self {
        let mut history = Self::empty(BeforeTheStart::WhatOtherStreamsLeft);
        history.window.reserve_exact(WINDOW_BYTES);
        history.window.extend_from_slice(&window.bytes);
        history.window.resize(HISTORY_BYTES, 0);
        history.handed_out = history.window.len();
        history
    }

    pub fn left(mut self) -> WindowLeft {
        if self.produced < as_count(HISTORY_BYTES) {
            self.window.copy_within(HISTORY_BYTES.., 0);
            self.window.truncate(HISTORY_BYTES);
        } else {
            let oldest = self.window.len().saturating_sub(HISTORY_BYTES);
            self.window.drain(..oldest);
            let written_last_at = self.produced & as_count(HISTORY_BYTES - 1);
            self.window
                .rotate_right(usize::try_from(written_last_at).unwrap_or(0));
        }
        WindowLeft { bytes: self.window }
    }

    pub fn reachable_bytes(&self) -> &[u8] {
        let oldest = self.window.len().saturating_sub(HISTORY_BYTES);
        self.window.get(oldest..).unwrap_or_default()
    }

    pub fn reachable_alone(&self) -> Self {
        self.with_window(self.reachable_bytes().to_vec())
    }

    pub fn with_room_to_go_on(&self) -> Self {
        let mut window = Vec::with_capacity(WINDOW_BYTES);
        window.extend_from_slice(self.reachable_bytes());
        self.with_window(window)
    }

    const fn with_window(&self, window: Vec<u8>) -> Self {
        Self {
            handed_out: window.len(),
            window,
            produced: self.produced,
            before_the_start: self.before_the_start,
        }
    }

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
            BeforeTheStart::Zeros | BeforeTheStart::WhatOtherStreamsLeft => as_count(HISTORY_BYTES),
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
