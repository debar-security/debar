use debar_platform::input::InputError;

pub const FRAME_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    Decoded { length: usize },
    LastBeforeTheInputFailed,
    NoMore,
}

pub trait FolderFrames {
    fn next_frame(&mut self) -> Result<Frame, InputError>;

    fn decoded(&self, length: usize) -> Option<&[u8]>;

    fn read_up_to(&self) -> u64;

    fn repaired(&self) -> bool;

    fn packed_bytes_read(&self) -> u64;

    fn passed_over_bytes_between_frames(&self) -> bool;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    pub packed_bytes_read: u64,
    pub decoded_up_to: u64,
}

impl Progress {
    #[must_use]
    pub fn or_further(self, other: Self) -> Self {
        Self {
            packed_bytes_read: self.packed_bytes_read.max(other.packed_bytes_read),
            decoded_up_to: self.decoded_up_to.max(other.decoded_up_to),
        }
    }
}

pub struct DecodedFolder<F> {
    frames: F,
    at: u64,
    frame_from: usize,
    frame_end: usize,
    input_failed_in_frame_at: Option<u64>,
    repaired_from: Option<u64>,
    no_more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    More,
    Enough,
}

impl<F: FolderFrames> DecodedFolder<F> {
    pub const fn new(frames: F) -> Self {
        Self {
            frames,
            at: 0,
            frame_from: 0,
            frame_end: 0,
            input_failed_in_frame_at: None,
            repaired_from: None,
            no_more: false,
        }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub fn read_up_to(&self) -> u64 {
        self.frames.read_up_to()
    }

    pub fn progress(&self) -> Progress {
        let not_handed_on = self.frame_end.saturating_sub(self.frame_from);
        Progress {
            packed_bytes_read: self.frames.packed_bytes_read(),
            decoded_up_to: self
                .at
                .saturating_add(u64::try_from(not_handed_on).unwrap_or(u64::MAX)),
        }
    }

    pub fn passed_over_bytes_between_frames(&self) -> bool {
        self.frames.passed_over_bytes_between_frames()
    }

    pub const fn frames_mut(&mut self) -> &mut F {
        &mut self.frames
    }

    pub fn repaired(&self) -> bool {
        self.frames.repaired()
    }

    pub const fn repaired_from(&self) -> Option<u64> {
        self.repaired_from
    }

    pub fn reached(&mut self, offset: u64) -> Result<bool, InputError> {
        loop {
            if self
                .input_failed_in_frame_at
                .is_some_and(|frame_start| frame_start < offset)
            {
                return Ok(false);
            }
            if self.at >= offset {
                return Ok(true);
            }
            if !self.frame_ready()? {
                return Ok(false);
            }
            self.advance(offset.saturating_sub(self.at));
        }
    }

    pub fn emitted(
        &mut self,
        length: u64,
        take: &mut dyn FnMut(&[u8]) -> Result<Wanted, InputError>,
    ) -> Result<(), InputError> {
        let mut left = length;
        while left > 0 {
            if !self.frame_ready()? {
                return Ok(());
            }
            let (from, to) = self.advance(left);
            left = left.saturating_sub(u64::try_from(to.saturating_sub(from)).unwrap_or(u64::MAX));
            let Some(bytes) = self.frames.decoded(to).and_then(|frame| frame.get(from..)) else {
                self.no_more = true;
                return Ok(());
            };
            if take(bytes)? == Wanted::Enough {
                return Ok(());
            }
        }
        Ok(())
    }

    fn frame_ready(&mut self) -> Result<bool, InputError> {
        while self.frame_from >= self.frame_end {
            if self.no_more || self.input_failed_in_frame_at.is_some() {
                return Ok(false);
            }
            let frame = self.frames.next_frame()?;
            if self.repaired_from.is_none() && self.frames.repaired() {
                self.repaired_from = Some(self.at);
            }
            match frame {
                Frame::NoMore => {
                    self.no_more = true;
                    return Ok(false);
                }
                Frame::Decoded { length } => {
                    self.frame_from = 0;
                    self.frame_end = length;
                }
                Frame::LastBeforeTheInputFailed => {
                    self.input_failed_in_frame_at = Some(self.at);
                    self.frame_from = 0;
                    self.frame_end = FRAME_BYTES;
                    return Ok(true);
                }
            }
        }
        Ok(true)
    }

    fn advance(&mut self, most: u64) -> (usize, usize) {
        let available = self.frame_end.saturating_sub(self.frame_from);
        let taken = usize::try_from(most).unwrap_or(usize::MAX).min(available);
        let from = self.frame_from;
        self.frame_from = from.saturating_add(taken);
        self.at = self
            .at
            .saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        (from, self.frame_from)
    }
}
